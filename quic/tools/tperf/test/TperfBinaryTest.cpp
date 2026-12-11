/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Runs the tperf binary the way a benchmark harness does: a server and a
// client process on loopback, with the client's tperf_summary line and the
// server's tperf_server_summary line parsed from stdout.

#include <folly/Subprocess.h>
#include <folly/io/IOBuf.h>
#include <folly/portability/GTest.h>
#include <quic/common/test/TestUtils.h>
#include <quic/server/ThreadedQuicServer.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace quic::tperf::test {

namespace {

using namespace std::chrono_literals;

// The field names and order of the summary lines are shared with mvfstr's
// tperf, so one harness parses both.
const std::vector<std::string> kClientKeys{
    "stack",
    "mode",
    "conns",
    "streams_per_conn",
    "duration_s",
    "bytes",
    "mbps",
    "conn_mbps_min",
    "conn_mbps_p50",
    "conn_mbps_max",
    "stream_bytes_min",
    "stream_bytes_max",
    "streams_opened"};
const std::vector<std::string> kClientPacedKeys{
    "stack",
    "mode",
    "conns",
    "streams_per_conn",
    "duration_s",
    "bytes",
    "mbps",
    "conn_mbps_min",
    "conn_mbps_p50",
    "conn_mbps_max",
    "stream_bytes_min",
    "stream_bytes_max",
    "streams_opened",
    "objects",
    "bad_objects",
    "lat_us_p50",
    "lat_us_p90",
    "lat_us_p99",
    "lat_us_p999",
    "lat_us_max"};
const std::vector<std::string> kServerKeys{"stack", "mode", "conns"};
const std::vector<std::string> kServerPacedKeys{
    "stack",
    "mode",
    "conns",
    "objects_sent",
    "objects_dropped",
    "late_ticks"};

enum class SummaryTag : uint8_t { Client, Server };

std::string tagName(SummaryTag tag) {
  return tag == SummaryTag::Client ? "tperf_summary" : "tperf_server_summary";
}

std::string readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream contents;
  contents << in.rdbuf();
  return contents.str();
}

std::vector<std::string> splitLines(const std::string& text) {
  std::vector<std::string> lines;
  std::istringstream in(text);
  std::string line;
  while (std::getline(in, line)) {
    lines.push_back(line);
  }
  return lines;
}

std::string tail(const std::string& text, size_t bytes = 4000) {
  return text.size() <= bytes ? text : text.substr(text.size() - bytes);
}

// A free UDP port on ::1, found by binding to port 0.
uint16_t pickFreeUdpPort() {
  const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
  if (fd < 0) {
    return 0;
  }
  sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_addr = in6addr_loopback;
  addr.sin6_port = 0;
  socklen_t len = sizeof(addr);
  uint16_t port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
    port = ntohs(addr.sin6_port);
  }
  ::close(fd);
  return port;
}

// One tperf process, with stdout and stderr in files.
class TperfProcess {
 public:
  TperfProcess(const std::string& label, std::vector<std::string> args)
      : args_(std::move(args)) {
    static std::atomic<int> counter{0};
    const std::string base = ::testing::TempDir() + "/tperf-" +
        std::to_string(::getpid()) + "-" + std::to_string(counter++) + "-" +
        label;
    outPath_ = base + ".out";
    errPath_ = base + ".err";
    outFd_ = ::open(outPath_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    errFd_ = ::open(errPath_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    std::vector<std::string> argv{binary()};
    argv.insert(argv.end(), args_.begin(), args_.end());
    proc_.emplace(
        argv,
        folly::Subprocess::Options()
            .stdinFd(folly::Subprocess::DEV_NULL)
            .stdoutFd(outFd_)
            .stderrFd(errFd_)
            .parentDeathSignal(SIGKILL));
  }

  ~TperfProcess() {
    if (proc_ && proc_->returnCode().running()) {
      proc_->kill();
      proc_->wait();
    }
    ::close(outFd_);
    ::close(errFd_);
  }

  TperfProcess(const TperfProcess&) = delete;
  TperfProcess& operator=(const TperfProcess&) = delete;

  static std::string binary() {
    const char* path = std::getenv("TPERF_BIN");
    return path ? std::string(path) : std::string();
  }

  // Waits for the process to exit. Kills it and returns false when it is
  // still running after `timeout`.
  bool waitForExit(std::chrono::milliseconds timeout) {
    if (!proc_->returnCode().running()) {
      return true;
    }
    if (!proc_->waitTimeout(timeout).running()) {
      return true;
    }
    proc_->kill();
    proc_->wait();
    return false;
  }

  // Waits until stderr contains `needle`. Returns false when the process
  // exits first or `timeout` passes.
  bool waitForStderr(
      const std::string& needle,
      std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
      if (err().find(needle) != std::string::npos) {
        return true;
      }
      if (!proc_->waitTimeout(20ms).running()) {
        return err().find(needle) != std::string::npos;
      }
    }
    return false;
  }

  void interrupt() {
    sendSignal(SIGINT);
  }

  void sendSignal(int signal) {
    if (proc_->returnCode().running()) {
      proc_->sendSignal(signal);
    }
  }

  [[nodiscard]] bool exitedWith(int status) const {
    const auto rc = proc_->returnCode();
    return rc.exited() && rc.exitStatus() == status;
  }

  [[nodiscard]] bool exitedNonZero() const {
    const auto rc = proc_->returnCode();
    return rc.exited() && rc.exitStatus() != 0;
  }

  [[nodiscard]] std::string out() const {
    return readFile(outPath_);
  }

  [[nodiscard]] std::string err() const {
    return readFile(errPath_);
  }

  [[nodiscard]] std::string describe() const {
    std::string args;
    for (const auto& arg : args_) {
      args += " " + arg;
    }
    return "\ntperf" + args + "\nstatus: " + proc_->returnCode().str() +
        "\nstdout:\n" + tail(out()) + "\nstderr (tail):\n" + tail(err());
  }

 private:
  std::vector<std::string> args_;
  std::string outPath_;
  std::string errPath_;
  int outFd_{-1};
  int errFd_{-1};
  std::optional<folly::Subprocess> proc_;
};

struct Summary {
  std::vector<std::string> keys;
  std::map<std::string, std::string> values;
};

// Every line of `text` whose first space-separated token is `tag`.
std::vector<std::string> taggedLines(const std::string& text, SummaryTag tag) {
  const auto name = tagName(tag);
  std::vector<std::string> found;
  for (const auto& line : splitLines(text)) {
    if (line == name || line.starts_with(name + " ")) {
      found.push_back(line);
    }
  }
  return found;
}

// Parses `tag key=value key=value ...`, with single spaces between fields.
std::optional<Summary> parseSummary(const std::string& line, SummaryTag tag) {
  std::vector<std::string> tokens;
  size_t start = 0;
  while (true) {
    const size_t space = line.find(' ', start);
    tokens.push_back(line.substr(start, space - start));
    if (space == std::string::npos) {
      break;
    }
    start = space + 1;
  }
  if (tokens.empty() || tokens.front() != tagName(tag)) {
    return std::nullopt;
  }
  Summary summary;
  for (size_t i = 1; i < tokens.size(); ++i) {
    const auto& token = tokens[i];
    const size_t eq = token.find('=');
    if (eq == std::string::npos || eq == 0 || eq + 1 == token.size() ||
        token.find('=', eq + 1) != std::string::npos) {
      return std::nullopt;
    }
    const auto key = token.substr(0, eq);
    summary.keys.push_back(key);
    summary.values[key] = token.substr(eq + 1);
  }
  return summary;
}

uint64_t asUint(const Summary& summary, const std::string& key) {
  const auto it = summary.values.find(key);
  if (it == summary.values.end()) {
    ADD_FAILURE() << "no " << key;
    return 0;
  }
  const auto& text = it->second;
  char* end = nullptr;
  const auto value = std::strtoull(text.c_str(), &end, 10);
  if (text.empty() || text[0] == '-' || *end != '\0') {
    ADD_FAILURE() << key << "=" << text << " is not an unsigned integer";
    return 0;
  }
  return value;
}

double asDouble(const Summary& summary, const std::string& key) {
  const auto it = summary.values.find(key);
  if (it == summary.values.end()) {
    ADD_FAILURE() << "no " << key;
    return 0;
  }
  const auto& text = it->second;
  char* end = nullptr;
  const double value = std::strtod(text.c_str(), &end);
  if (text.empty() || *end != '\0') {
    ADD_FAILURE() << key << "=" << text << " is not a number";
    return 0;
  }
  return value;
}

std::string asString(const Summary& summary, const std::string& key) {
  const auto it = summary.values.find(key);
  return it == summary.values.end() ? std::string() : it->second;
}

bool near(double actual, double expected, double relative, double absolute) {
  return std::abs(actual - expected) <=
      std::max(std::abs(expected) * relative, absolute);
}

// Reads the one `tag` line from `stdoutText`: it must be the only such line
// and the last line of stdout.
void expectOneSummary(
    const std::string& stdoutText,
    SummaryTag tag,
    const std::vector<std::string>& expectedKeys,
    Summary& summary) {
  const auto lines = taggedLines(stdoutText, tag);
  ASSERT_EQ(lines.size(), 1u) << "stdout:\n" << tail(stdoutText);
  const auto all = splitLines(stdoutText);
  ASSERT_FALSE(all.empty());
  EXPECT_EQ(all.back(), lines.front())
      << tagName(tag) << " is not the last line";
  const auto parsed = parseSummary(lines.front(), tag);
  ASSERT_TRUE(parsed.has_value()) << "malformed: " << lines.front();
  ASSERT_EQ(parsed->keys, expectedKeys) << lines.front();
  summary = *parsed;
}

struct PairRun {
  std::string clientOut;
  std::string clientErr;
  std::string serverOut;
  std::string serverErr;
};

// Starts a server, runs a client against it for `durationS` seconds, then
// interrupts the server and waits for it to exit. `whileRunning`, if given,
// gets the server once the client has started.
void runPair(
    const std::vector<std::string>& serverFlags,
    const std::vector<std::string>& clientFlags,
    PairRun& run,
    int durationS = 2,
    const std::function<void(TperfProcess& server)>& whileRunning = {}) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  const uint16_t port = pickFreeUdpPort();
  ASSERT_NE(port, 0) << "no free UDP port on ::1";
  const std::string portFlag = "--port=" + std::to_string(port);

  std::vector<std::string> serverArgs{"--mode=server", "--host=::1", portFlag};
  serverArgs.insert(serverArgs.end(), serverFlags.begin(), serverFlags.end());
  TperfProcess server("server", serverArgs);
  ASSERT_TRUE(server.waitForStderr("tperf server started at", 60s))
      << "server did not start" << server.describe();

  std::vector<std::string> clientArgs{
      "--mode=client",
      "--host=::1",
      portFlag,
      "--duration=" + std::to_string(durationS)};
  clientArgs.insert(clientArgs.end(), clientFlags.begin(), clientFlags.end());
  TperfProcess client("client", clientArgs);
  if (whileRunning) {
    whileRunning(server);
  }
  const bool clientDone = client.waitForExit(60s);

  server.interrupt();
  const bool serverDone = server.waitForExit(20s);

  run.clientOut = client.out();
  run.clientErr = client.err();
  run.serverOut = server.out();
  run.serverErr = server.err();
  ASSERT_TRUE(clientDone) << "client did not finish" << client.describe();
  ASSERT_TRUE(client.exitedWith(0)) << client.describe();
  ASSERT_TRUE(serverDone) << "server did not exit on SIGINT"
                          << server.describe();
}

// Runs tperf with flags it must refuse. It has to know the flag (gflags would
// otherwise refuse it as unknown), exit non-zero and name the flag.
void expectRejected(
    const std::vector<std::string>& flags,
    const std::string& flagName) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  const uint16_t port = pickFreeUdpPort();
  ASSERT_NE(port, 0) << "no free UDP port on ::1";
  std::vector<std::string> args{"--host=::1", "--port=" + std::to_string(port)};
  args.insert(args.end(), flags.begin(), flags.end());
  TperfProcess proc("reject", args);
  ASSERT_TRUE(proc.waitForExit(30s)) << "tperf kept running" << proc.describe();
  const auto err = proc.err();
  EXPECT_EQ(err.find("unknown command line flag"), std::string::npos)
      << proc.describe();
  EXPECT_TRUE(proc.exitedNonZero()) << proc.describe();
  EXPECT_NE(err.find(flagName), std::string::npos) << proc.describe();
}

// The N of the client's existing "Received N bytes in 2 seconds." line.
std::optional<uint64_t> receivedBytesLine(const std::string& stderrText) {
  const std::string prefix = "Received ";
  const std::string suffix = " bytes in 2 seconds.";
  for (const auto& line : splitLines(stderrText)) {
    const auto begin = line.find(prefix);
    if (begin == std::string::npos) {
      continue;
    }
    const auto digits = begin + prefix.size();
    const auto end = line.find(suffix, digits);
    if (end == std::string::npos || end == digits ||
        line.find_first_not_of("0123456789", digits) != end) {
      continue;
    }
    return std::stoull(line.substr(digits, end - digits));
  }
  return std::nullopt;
}

// The <flag> element of `xml` (gflags --helpxml output) named `name`.
std::string flagXml(const std::string& xml, const std::string& name) {
  const auto at = xml.find("<name>" + name + "</name>");
  if (at == std::string::npos) {
    return std::string();
  }
  const auto begin = xml.rfind("<flag>", at);
  const auto end = xml.find("</flag>", at);
  if (begin == std::string::npos || end == std::string::npos) {
    return std::string();
  }
  return xml.substr(begin, end - begin);
}

std::string xmlField(const std::string& flag, const std::string& field) {
  const std::string open = "<" + field + ">";
  const auto begin = flag.find(open);
  const auto end = flag.find("</" + field + ">");
  if (begin == std::string::npos || end == std::string::npos) {
    return std::string();
  }
  return flag.substr(begin + open.size(), end - begin - open.size());
}

// The bytes of every open stream by connection, from the client's per-stream
// breakdown on stderr ("conn: <c>, stream: <s>, bytes: <b>").
std::map<uint64_t, std::vector<uint64_t>> streamBytesByConn(
    const std::string& stderrText) {
  std::map<uint64_t, std::vector<uint64_t>> byConn;
  auto number = [](const std::string& line, const std::string& key) {
    const auto at = line.find(key);
    return at == std::string::npos
        ? std::optional<uint64_t>()
        : std::optional<uint64_t>(
              std::strtoull(line.c_str() + at + key.size(), nullptr, 10));
  };
  for (const auto& line : splitLines(stderrText)) {
    const auto conn = number(line, "conn: ");
    const auto bytes = number(line, ", bytes: ");
    if (conn && bytes && line.find(", stream: ") != std::string::npos) {
      byConn[*conn].push_back(*bytes);
    }
  }
  return byConn;
}

// The bytes of every open stream from the per-stream breakdown of a client
// with one connection ("stream: <s>, bytes: <b>").
std::vector<uint64_t> openStreamBytes(const std::string& stderrText) {
  std::vector<uint64_t> bytes;
  const std::string key = ", bytes: ";
  for (const auto& line : splitLines(stderrText)) {
    const auto at = line.find(key);
    if (at != std::string::npos &&
        line.find("] stream: ") != std::string::npos) {
      bytes.push_back(
          std::strtoull(line.c_str() + at + key.size(), nullptr, 10));
    }
  }
  return bytes;
}

// A paced object of `length` bytes: the 16-byte header (length, sequence and
// send time, in network byte order) and zeros.
std::string pacedObject(uint32_t length) {
  const auto sendTimeNs = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  std::string bytes;
  auto put = [&bytes](uint64_t value, int width) {
    for (int shift = (width - 1) * 8; shift >= 0; shift -= 8) {
      bytes.push_back(static_cast<char>((value >> shift) & 0xff));
    }
  };
  put(length, 4);
  put(0, 4);
  put(sendTimeNs, 8);
  bytes.resize(length, '\0');
  return bytes;
}

// What LoneFinServer writes on its two streams.
struct LoneFinStreams {
  // Ends with a FIN of its own.
  std::string finished;
  // Stays open.
  std::string open;
};

// An mvfst server that writes each of `streams` on a unidirectional stream,
// and sends the FIN of the first on its own once the client has acknowledged
// its bytes, so the FIN reaches a client that has read all of the stream.
// tperf's server sends each FIN with data; mvfstr's tperf can send it alone.
class LoneFinServer {
 public:
  explicit LoneFinServer(LoneFinStreams streams)
      : server_(
            quic::ServerOptions(),
            std::make_unique<Factory>(std::move(streams))) {
    port_ = server_.start(quic::SocketAddress("::1", 0), 1).getPort();
  }

  [[nodiscard]] uint16_t port() const {
    return port_;
  }

 private:
  class Handler : public quic::QuicSocket::ConnectionSetupCallback,
                  public quic::QuicSocket::ConnectionCallback,
                  public quic::ByteEventCallback {
   public:
    explicit Handler(LoneFinStreams streams) : streams_(std::move(streams)) {}

    void setTransport(std::shared_ptr<quic::QuicServerTransport> transport) {
      transport_ = std::move(transport);
    }

    void onTransportReady() noexcept override {
      const auto finished = transport_->createUnidirectionalStream();
      const auto open = transport_->createUnidirectionalStream();
      if (!finished || !open) {
        ADD_FAILURE() << "the server could not open its streams";
        return;
      }
      finishedStream_ = *finished;
      // onByteEvent hears when the client acknowledges the last byte.
      auto written = transport_->writeChain(
          *finished, folly::IOBuf::copyBuffer(streams_.finished), false, this);
      EXPECT_TRUE(written.has_value());
      written = transport_->writeChain(
          *open, folly::IOBuf::copyBuffer(streams_.open), false);
      EXPECT_TRUE(written.has_value());
    }

    void onByteEvent(quic::ByteEvent event) override {
      if (transport_ && event.type == quic::ByteEvent::Type::ACK &&
          event.id == finishedStream_) {
        EXPECT_TRUE(
            transport_->writeChain(finishedStream_, nullptr, true).has_value());
      }
    }

    void onByteEventCanceled(quic::ByteEventCancellation /*event*/) override {}

    void onConnectionSetupError(quic::QuicError /*error*/) noexcept override {
      transport_.reset();
    }

    void onConnectionError(quic::QuicError /*error*/) noexcept override {
      transport_.reset();
    }

    void onConnectionEnd() noexcept override {
      transport_.reset();
    }

    void onNewBidirectionalStream(quic::StreamId /*id*/) noexcept override {}

    void onNewUnidirectionalStream(quic::StreamId /*id*/) noexcept override {}

    void onStopSending(
        quic::StreamId /*id*/,
        quic::ApplicationErrorCode /*error*/) noexcept override {}

   private:
    const LoneFinStreams streams_;
    quic::StreamId finishedStream_{0};
    std::shared_ptr<quic::QuicServerTransport> transport_;
  };

  class Factory : public quic::QuicServerTransportFactory {
   public:
    explicit Factory(LoneFinStreams streams) : streams_(std::move(streams)) {}

    quic::QuicServerTransport::Ptr make(
        folly::EventBase* evb,
        std::unique_ptr<folly::AsyncUDPSocket> sock,
        const quic::SocketAddress& /*peer*/,
        quic::QuicVersion /*version*/) noexcept override {
      auto handler = std::make_unique<Handler>(streams_);
      auto transport = quic::QuicServerTransport::make(
          evb, std::move(sock), handler.get(), handler.get(), ctx_);
      handler->setTransport(transport);
      std::scoped_lock lock(mutex_);
      handlers_.push_back(std::move(handler));
      return transport;
    }

   private:
    const LoneFinStreams streams_;
    const std::shared_ptr<const fizz::server::FizzServerContext> ctx_{
        ::quic::test::createServerCtx()};
    std::mutex mutex_;
    std::vector<std::unique_ptr<Handler>> handlers_;
  };

  quic::ThreadedQuicServer server_;
  uint16_t port_{0};
};

} // namespace

TEST(TperfFlagsTest, NewFlagsHaveTheirDefaults) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  TperfProcess proc("helpxml", {"--helpxml"});
  ASSERT_TRUE(proc.waitForExit(30s)) << proc.describe();
  const auto xml = proc.out();

  const std::map<std::string, std::string> defaults{
      {"num_streams", "1"},
      {"num_conns", "1"},
      {"object_rate", "0"},
      {"object_size", "1200"},
  };
  for (const auto& [name, expected] : defaults) {
    const auto flag = flagXml(xml, name);
    ASSERT_FALSE(flag.empty()) << "no --" << name << " flag";
    EXPECT_EQ(xmlField(flag, "default"), expected) << flag;
  }

  // Latency compares the server's and the client's CLOCK_MONOTONIC, so the
  // help has to say that it needs both on one host.
  EXPECT_NE(
      xmlField(flagXml(xml, "object_rate"), "meaning").find("host"),
      std::string::npos)
      << flagXml(xml, "object_rate");
}

TEST(TperfFlagsTest, ServerRefusesNumConns) {
  expectRejected({"--mode=server", "--num_conns=2"}, "num_conns");
}

TEST(TperfFlagsTest, ClientRefusesZeroConns) {
  expectRejected({"--mode=client", "--num_conns=0"}, "num_conns");
}

// A paced object starts with a 16-byte header, so it cannot be smaller.
TEST(TperfFlagsTest, ServerRefusesObjectsSmallerThanTheHeader) {
  expectRejected(
      {"--mode=server", "--object_rate=50", "--object_size=15"}, "object_size");
}

TEST(TperfFlagsTest, ClientRefusesObjectsSmallerThanTheHeader) {
  expectRejected(
      {"--mode=client", "--object_rate=50", "--object_size=15"}, "object_size");
}

// The harness gives the client the server's --num_streams, --object_rate and
// --object_size, and the client labels its summary with them. Nothing listens
// on the port, so the run ends at once with no data.
TEST(TperfFlagsTest, ClientTakesTheSharedFlagsForItsSummary) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  const uint16_t port = pickFreeUdpPort();
  ASSERT_NE(port, 0) << "no free UDP port on ::1";
  TperfProcess client(
      "shared",
      {"--mode=client",
       "--host=::1",
       "--port=" + std::to_string(port),
       "--duration=60",
       "--num_streams=3",
       "--object_rate=50",
       "--object_size=1000"});
  ASSERT_TRUE(client.waitForExit(30s))
      << "client did not finish" << client.describe();
  ASSERT_TRUE(client.exitedWith(0)) << client.describe();

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      client.out(), SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "mode"), "paced");
  EXPECT_EQ(asUint(summary, "streams_per_conn"), 3u);
  EXPECT_EQ(asUint(summary, "streams_opened"), 0u);
  EXPECT_EQ(asUint(summary, "objects"), 0u);
  EXPECT_EQ(asUint(summary, "bad_objects"), 0u);
}

// The burst sender has its own streams and schedule, so a server given both
// would send bursts while its summary said paced.
TEST(TperfFlagsTest, ServerRefusesObjectRateWithBurstDeadline) {
  expectRejected(
      {"--mode=server", "--object_rate=50", "--burst_deadline_ms=10"},
      "burst_deadline_ms");
}

// With no new flags a run prints what it printed before, then the summary.
TEST(TperfSmokeTest, DefaultRunKeepsItsOutputAndAddsTheSummary) {
  PairRun run;
  ASSERT_NO_FATAL_FAILURE(runPair({}, {}, run));

  const auto receivedBytes = receivedBytesLine(run.clientErr);
  ASSERT_TRUE(receivedBytes.has_value()) << tail(run.clientErr);
  EXPECT_NE(run.clientErr.find("Overall throughput: "), std::string::npos);
  EXPECT_NE(
      run.clientErr.find("Average per Stream throughput: "), std::string::npos);

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientKeys, summary));
  EXPECT_EQ(asString(summary, "stack"), "mvfst");
  EXPECT_EQ(asString(summary, "mode"), "saturate");
  EXPECT_EQ(asUint(summary, "conns"), 1u);
  EXPECT_EQ(asUint(summary, "streams_per_conn"), 1u);
  EXPECT_EQ(asUint(summary, "streams_opened"), 1u);
  // --duration, as in tperf's throughput lines above and in mvfstr's summary.
  EXPECT_EQ(asString(summary, "duration_s"), "2");
  const double duration = asDouble(summary, "duration_s");

  const uint64_t bytes = asUint(summary, "bytes");
  EXPECT_EQ(bytes, *receivedBytes);
  EXPECT_GT(bytes, 0u);
  const double mbps = asDouble(summary, "mbps");
  EXPECT_TRUE(near(mbps, bytes * 8.0 / 1e6 / duration, 0.01, 0.05))
      << "mbps=" << mbps << " bytes=" << bytes;
  for (const auto& key : {"conn_mbps_min", "conn_mbps_p50", "conn_mbps_max"}) {
    EXPECT_TRUE(near(asDouble(summary, key), mbps, 0.01, 0.05)) << key;
  }
  EXPECT_EQ(asUint(summary, "stream_bytes_min"), bytes);
  EXPECT_EQ(asUint(summary, "stream_bytes_max"), bytes);

  Summary server;
  ASSERT_NO_FATAL_FAILURE(
      expectOneSummary(run.serverOut, SummaryTag::Server, kServerKeys, server));
  EXPECT_EQ(asString(server, "stack"), "mvfst");
  EXPECT_EQ(asString(server, "mode"), "saturate");
  EXPECT_EQ(asUint(server, "conns"), 1u);

  // When the client closes, a server still waiting to write logs it per
  // stream, as it always has.
  for (const auto& line : splitLines(run.serverErr)) {
    if (line.find("write error") != std::string::npos) {
      EXPECT_NE(line.find("write error with stream="), std::string::npos)
          << line;
    }
  }
}

// A run whose connections all end before --duration still ends with the
// summary. Nothing listens on the port, so both connections fail at once.
TEST(TperfSmokeTest, ClientPrintsTheSummaryWhenItsConnectionsEndEarly) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  const uint16_t port = pickFreeUdpPort();
  ASSERT_NE(port, 0) << "no free UDP port on ::1";
  TperfProcess client(
      "early",
      {"--mode=client",
       "--host=::1",
       "--port=" + std::to_string(port),
       "--duration=60",
       "--num_conns=2"});
  ASSERT_TRUE(client.waitForExit(30s))
      << "client did not finish" << client.describe();

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(
      expectOneSummary(client.out(), SummaryTag::Client, kClientKeys, summary));
  EXPECT_EQ(asString(summary, "stack"), "mvfst");
  EXPECT_EQ(asString(summary, "mode"), "saturate");
  EXPECT_EQ(asUint(summary, "conns"), 2u);
  EXPECT_EQ(asString(summary, "duration_s"), "60");
  EXPECT_EQ(asUint(summary, "bytes"), 0u);
  EXPECT_EQ(asString(summary, "mbps"), "0.000");
  EXPECT_EQ(asUint(summary, "streams_opened"), 0u);
}

// Saturate with 4 connections of 16 streams: every stream gets bytes. The
// connections run independent congestion controllers, so only the streams of
// one connection have to share evenly (SaturateIsFairWithinEachConnection).
TEST(TperfSmokeTest, SaturateStripesFourConnsOfSixteenStreams) {
  PairRun run;
  ASSERT_NO_FATAL_FAILURE(runPair(
      {"--num_streams=16"}, {"--num_conns=4", "--num_streams=16"}, run));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientKeys, summary));
  EXPECT_EQ(asString(summary, "stack"), "mvfst");
  EXPECT_EQ(asString(summary, "mode"), "saturate");
  EXPECT_EQ(asUint(summary, "conns"), 4u);
  EXPECT_EQ(asUint(summary, "streams_per_conn"), 16u);
  EXPECT_EQ(asUint(summary, "streams_opened"), 64u);

  const uint64_t bytes = asUint(summary, "bytes");
  const double duration = asDouble(summary, "duration_s");
  const double mbps = asDouble(summary, "mbps");
  EXPECT_TRUE(near(mbps, bytes * 8.0 / 1e6 / duration, 0.01, 0.05))
      << "mbps=" << mbps << " bytes=" << bytes;
  const double connMin = asDouble(summary, "conn_mbps_min");
  const double connP50 = asDouble(summary, "conn_mbps_p50");
  const double connMax = asDouble(summary, "conn_mbps_max");
  EXPECT_GT(connMin, 0);
  EXPECT_LE(connMin, connP50);
  EXPECT_LE(connP50, connMax);
  EXPECT_LE(connMin, mbps / 4 * 1.01);
  EXPECT_GE(connMax, mbps / 4 * 0.99);

  EXPECT_GT(asUint(summary, "stream_bytes_min"), 0u);

  Summary server;
  ASSERT_NO_FATAL_FAILURE(
      expectOneSummary(run.serverOut, SummaryTag::Server, kServerKeys, server));
  EXPECT_EQ(asString(server, "mode"), "saturate");
  EXPECT_EQ(asUint(server, "conns"), 4u);
}

// The fairness check of the design, per connection: in each of 4 connections
// every one of its 16 streams gets bytes, and the largest stream gets at most
// twice the smallest.
TEST(TperfSmokeTest, SaturateIsFairWithinEachConnection) {
  PairRun run;
  ASSERT_NO_FATAL_FAILURE(runPair(
      {"--num_streams=16"}, {"--num_conns=4", "--num_streams=16"}, run));

  const auto byConn = streamBytesByConn(run.clientErr);
  ASSERT_EQ(byConn.size(), 4u) << tail(run.clientErr);
  for (const auto& [conn, bytes] : byConn) {
    ASSERT_EQ(bytes.size(), 16u) << "conn " << conn;
    const auto [min, max] = std::ranges::minmax(bytes);
    EXPECT_GT(min, 0u) << "conn " << conn;
    EXPECT_LE(max, 2 * min)
        << "conn " << conn << ": min=" << min << " max=" << max;
  }
}

// Paced with 8 connections of 2 streams at 50 objects/s of 1200 bytes:
// 8 x 2 x 50 x 2 s = 1600 objects, with loopback latency well under 50 ms.
TEST(TperfSmokeTest, PacedEightConnsOfTwoStreams) {
  PairRun run;
  const std::vector<std::string> paced{
      "--num_streams=2", "--object_rate=50", "--object_size=1200"};
  std::vector<std::string> clientFlags{"--num_conns=8"};
  clientFlags.insert(clientFlags.end(), paced.begin(), paced.end());
  ASSERT_NO_FATAL_FAILURE(runPair(paced, clientFlags, run));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "stack"), "mvfst");
  EXPECT_EQ(asString(summary, "mode"), "paced");
  EXPECT_EQ(asUint(summary, "conns"), 8u);
  EXPECT_EQ(asUint(summary, "streams_per_conn"), 2u);
  EXPECT_EQ(asUint(summary, "streams_opened"), 16u);

  const uint64_t objects = asUint(summary, "objects");
  EXPECT_GE(objects, 1440u);
  EXPECT_LE(objects, 1760u);
  EXPECT_EQ(asUint(summary, "bad_objects"), 0u);
  // Only the object in flight on each stream at the end is partial.
  const uint64_t bytes = asUint(summary, "bytes");
  EXPECT_GE(bytes, objects * 1200);
  EXPECT_LE(bytes, (objects + 16) * 1200);
  const double duration = asDouble(summary, "duration_s");
  EXPECT_TRUE(
      near(asDouble(summary, "mbps"), bytes * 8.0 / 1e6 / duration, 0.02, 0.5));

  const uint64_t p50 = asUint(summary, "lat_us_p50");
  const uint64_t p90 = asUint(summary, "lat_us_p90");
  const uint64_t p99 = asUint(summary, "lat_us_p99");
  const uint64_t p999 = asUint(summary, "lat_us_p999");
  const uint64_t max = asUint(summary, "lat_us_max");
  EXPECT_GT(p50, 0u);
  EXPECT_LE(p50, p90);
  EXPECT_LE(p90, p99);
  EXPECT_LE(p99, p999);
  EXPECT_LE(p999, max);
  // An object carries the time its tick was due, so the slowest few samples
  // include any wait for the server's loop: the other connections'
  // handshakes, or a host busy with other work. The bulk stays on loopback's
  // scale.
  EXPECT_LT(p99, 50000u) << run.clientOut;

  Summary server;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.serverOut, SummaryTag::Server, kServerPacedKeys, server));
  EXPECT_EQ(asString(server, "stack"), "mvfst");
  EXPECT_EQ(asString(server, "mode"), "paced");
  EXPECT_EQ(asUint(server, "conns"), 8u);
  EXPECT_GE(asUint(server, "objects_sent"), objects);
  EXPECT_EQ(asUint(server, "objects_dropped"), 0u);
  // Present and an integer; how many ticks run late depends on the host.
  static_cast<void>(asUint(server, "late_ticks"));
}

// Paced past what the connection can carry: 8 streams of 20000-byte objects at
// 1000 objects/s each, through a fixed 30000-byte window. Objects queue on
// their streams, the oldest past 64 are dropped, ticks start with objects of
// earlier ticks still queued, and a written object has waited behind a full
// queue of about 64 ticks (64 ms).
TEST(TperfSmokeTest, PacedBackpressureQueuesAndDropsTheOldest) {
  PairRun run;
  const std::vector<std::string> paced{
      "--num_streams=8", "--object_rate=1000", "--object_size=20000"};
  std::vector<std::string> clientFlags{
      "--window=30000", "--autotune_window=false"};
  clientFlags.insert(clientFlags.end(), paced.begin(), paced.end());
  ASSERT_NO_FATAL_FAILURE(runPair(paced, clientFlags, run));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "mode"), "paced");
  const uint64_t objects = asUint(summary, "objects");
  EXPECT_GT(objects, 0u);
  const uint64_t p50 = asUint(summary, "lat_us_p50");
  EXPECT_GE(p50, 32000u);
  EXPECT_LE(p50, 256000u);

  Summary server;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.serverOut, SummaryTag::Server, kServerPacedKeys, server));
  EXPECT_EQ(asString(server, "mode"), "paced");
  EXPECT_GE(asUint(server, "objects_sent"), objects);
  EXPECT_GT(asUint(server, "objects_dropped"), 0u);
  EXPECT_GT(asUint(server, "late_ticks"), 0u);
}

// An object's send time is when its tick was due, not when the server got to
// it. A server stopped for 800 ms writes the objects of the ticks it missed
// once it resumes, and the client sees the stop in their latency.
TEST(TperfSmokeTest, PacedLatencyIncludesAServerStall) {
  PairRun run;
  const std::vector<std::string> paced{
      "--num_streams=1", "--object_rate=50", "--object_size=1200"};
  ASSERT_NO_FATAL_FAILURE(
      runPair(paced, paced, run, 3, [](TperfProcess& server) {
        ASSERT_TRUE(server.waitForStderr("Starting sends to client.", 30s))
            << server.describe();
        std::this_thread::sleep_for(300ms);
        server.sendSignal(SIGSTOP);
        std::this_thread::sleep_for(800ms);
        server.sendSignal(SIGCONT);
      }));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_GT(asUint(summary, "objects"), 0u);
  EXPECT_EQ(asUint(summary, "bad_objects"), 0u);
  EXPECT_GE(asUint(summary, "lat_us_max"), 400000u);
}

// A client given another --object_size than the server counts the first object
// of each stream as bad and reads no more objects from that stream, so it
// takes no latency.
TEST(TperfSmokeTest, PacedObjectsOfAnotherSizeCountAsBad) {
  PairRun run;
  ASSERT_NO_FATAL_FAILURE(runPair(
      {"--num_streams=2", "--object_rate=50", "--object_size=1200"},
      {"--num_streams=2", "--object_rate=50", "--object_size=1000"},
      run));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "mode"), "paced");
  EXPECT_EQ(asUint(summary, "streams_opened"), 2u);
  EXPECT_EQ(asUint(summary, "objects"), 0u);
  EXPECT_EQ(asUint(summary, "bad_objects"), 2u);
  EXPECT_EQ(asUint(summary, "lat_us_max"), 0u);
}

// --bytes_per_stream=5000 with 1200-byte objects: a stream ends after its
// fifth object (the first boundary at or past 5000 bytes) and a new stream
// takes its place.
TEST(TperfSmokeTest, PacedRolloverOpensNewStreams) {
  PairRun run;
  ASSERT_NO_FATAL_FAILURE(runPair(
      {"--num_streams=2",
       "--object_rate=50",
       "--object_size=1200",
       "--bytes_per_stream=5000"},
      {"--num_conns=2",
       "--num_streams=2",
       "--object_rate=50",
       "--object_size=1200"},
      run));

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.clientOut, SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "mode"), "paced");
  EXPECT_EQ(asUint(summary, "conns"), 2u);
  const uint64_t opened = asUint(summary, "streams_opened");
  EXPECT_GT(opened, asUint(summary, "streams_per_conn") * 2);
  EXPECT_GT(opened, 4u);
  EXPECT_EQ(asUint(summary, "stream_bytes_max"), 6000u);

  const uint64_t objects = asUint(summary, "objects");
  EXPECT_GE(objects, 360u);
  EXPECT_LE(objects, 440u);
  // Every stream ends on an object boundary.
  EXPECT_EQ(asUint(summary, "bad_objects"), 0u);

  Summary server;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      run.serverOut, SummaryTag::Server, kServerPacedKeys, server));
  EXPECT_EQ(asString(server, "mode"), "paced");
  EXPECT_EQ(asUint(server, "conns"), 2u);
}

// A FIN that arrives after the client has read the last byte of its stream
// comes back from the read with no bytes. It still ends the stream: here
// inside an object, which counts as bad, and the stream leaves the breakdown
// of open streams. The other stream carries one whole object and stays open.
TEST(TperfSmokeTest, ClientEndsAStreamOnALoneFin) {
  ASSERT_FALSE(TperfProcess::binary().empty()) << "TPERF_BIN is not set";
  LoneFinServer server(
      {.finished = pacedObject(100).substr(0, 50), .open = pacedObject(100)});
  TperfProcess client(
      "lone-fin",
      {"--mode=client",
       "--host=::1",
       "--port=" + std::to_string(server.port()),
       "--duration=1",
       "--num_streams=2",
       "--object_rate=50",
       "--object_size=100"});
  ASSERT_TRUE(client.waitForExit(30s))
      << "client did not finish" << client.describe();
  ASSERT_TRUE(client.exitedWith(0)) << client.describe();

  Summary summary;
  ASSERT_NO_FATAL_FAILURE(expectOneSummary(
      client.out(), SummaryTag::Client, kClientPacedKeys, summary));
  EXPECT_EQ(asString(summary, "mode"), "paced");
  EXPECT_EQ(asUint(summary, "streams_opened"), 2u);
  EXPECT_EQ(asUint(summary, "bytes"), 150u);
  EXPECT_EQ(asUint(summary, "stream_bytes_min"), 50u);
  EXPECT_EQ(asUint(summary, "stream_bytes_max"), 100u);
  EXPECT_EQ(asUint(summary, "objects"), 1u);
  EXPECT_EQ(asUint(summary, "bad_objects"), 1u);
  EXPECT_EQ(openStreamBytes(client.err()), std::vector<uint64_t>{100})
      << tail(client.err());
}

} // namespace quic::tperf::test
