/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <quic/common/MvfstLogging.h>
#include <quic/happyeyeballs/QuicHappyEyeballsFunctions.h>

#include <quic/common/SocketUtil.h>

#include <quic/state/StateData.h>

#include <folly/io/SocketOptionMap.h>
#include <folly/portability/Sockets.h>

#include <chrono>
#include <memory>

// This hook is invoked by mvfst for every UDP socket it creates.
#if FOLLY_HAVE_WEAK_SYMBOLS
extern "C" FOLLY_ATTR_WEAK void mvfst_hook_on_socket_create(int fd);
#else
static void (*mvfst_hook_on_socket_create)(int fd) = nullptr;
#endif

namespace fsp = folly::portability::sockets;

namespace quic {

void happyEyeballsAddPeerAddress(
    QuicClientConnectionState& connection,
    const quic::SocketAddress& peerAddress) {
  // TODO: Do not wait for both IPv4 and IPv6 addresses to return before
  // attempting connection establishment. -- RFC8305
  // RFC8305 HappyEyeballs version 2 implementation will be more complex:
  // HappyEyeballs cache should be checked before DNS queries while the connect
  // part in built within QUIC, which will make HappyEyeballs module separated
  // in two code bases.
  // Current implementation (version 1) will assume all addresses are supplied
  // before start(), that is, addNewPeerAddress cannot be called after start()
  // is called.

  // TODO: Support multiple addresses

  if (peerAddress.getFamily() == AF_INET) {
    MVDCHECK(!connection.happyEyeballsState.v4PeerAddress.isInitialized());
    connection.happyEyeballsState.v4PeerAddress = peerAddress;
  } else {
    MVDCHECK(!connection.happyEyeballsState.v6PeerAddress.isInitialized());
    connection.happyEyeballsState.v6PeerAddress = peerAddress;
  }
}

void happyEyeballsAddSocket(
    QuicClientConnectionState& connection,
    std::unique_ptr<QuicAsyncUDPSocket> socket) {
  connection.happyEyeballsState.secondSocket = std::move(socket);
}

void startHappyEyeballs(
    QuicClientConnectionState& connection,
    QuicEventBase* evb,
    sa_family_t cachedFamily,
    QuicTimerCallback& connAttemptDelayTimeout,
    std::chrono::milliseconds connAttempDelay,
    QuicAsyncUDPSocket::ErrMessageCallback* errMsgCallback,
    QuicAsyncUDPSocket::ReadCallback* readCallback,
    const folly::SocketOptionMap& options) {
  if (connection.happyEyeballsState.v6PeerAddress.isInitialized() &&
      connection.happyEyeballsState.v4PeerAddress.isInitialized()) {
    // A second socket has to be added before happy eyeballs starts
    MVDCHECK(connection.happyEyeballsState.secondSocket);

    if (cachedFamily == AF_INET) {
      connection.originalPeerAddress =
          connection.happyEyeballsState.v4PeerAddress;
      connection.peerAddress = connection.happyEyeballsState.v4PeerAddress;
      connection.happyEyeballsState.secondPeerAddress =
          connection.happyEyeballsState.v6PeerAddress;
    } else {
      connection.originalPeerAddress =
          connection.happyEyeballsState.v6PeerAddress;
      connection.peerAddress = connection.happyEyeballsState.v6PeerAddress;
      connection.happyEyeballsState.secondPeerAddress =
          connection.happyEyeballsState.v4PeerAddress;
    }

    connection.happyEyeballsState.connAttemptDelayTimeout =
        &connAttemptDelayTimeout;

    evb->scheduleTimeout(&connAttemptDelayTimeout, connAttempDelay);

    auto res = happyEyeballsSetUpSocket(
        *connection.happyEyeballsState.secondSocket,
        connection.localAddress,
        connection.happyEyeballsState.secondPeerAddress,
        connection.transportSettings,
        connection.socketTos.value,
        errMsgCallback,
        readCallback,
        options);
    if (res.hasError()) {
      connAttemptDelayTimeout.cancelTimerCallback();
      connection.happyEyeballsState.finished = true;
    }
  } else if (connection.happyEyeballsState.v6PeerAddress.isInitialized()) {
    connection.originalPeerAddress =
        connection.happyEyeballsState.v6PeerAddress;
    connection.peerAddress = connection.happyEyeballsState.v6PeerAddress;
    connection.happyEyeballsState.finished = true;
  } else if (connection.happyEyeballsState.v4PeerAddress.isInitialized()) {
    connection.originalPeerAddress =
        connection.happyEyeballsState.v4PeerAddress;
    connection.peerAddress = connection.happyEyeballsState.v4PeerAddress;
    connection.happyEyeballsState.finished = true;
  }
}

quic::Expected<void, QuicError> happyEyeballsSetUpSocket(
    QuicAsyncUDPSocket& socket,
    Optional<quic::SocketAddress> localAddress,
    const quic::SocketAddress& peerAddress,
    const TransportSettings& transportSettings,
    const uint8_t socketTos,
    QuicAsyncUDPSocket::ErrMessageCallback* errMsgCallback,
    QuicAsyncUDPSocket::ReadCallback* readCallback,
    const folly::SocketOptionMap& options) {
  auto sockFamily = localAddress.value_or(peerAddress).getFamily();
  auto result = socket.setReuseAddr(false);
  if (!result) {
    return quic::make_unexpected(result.error());
  }
  if (transportSettings.readEcnOnIngress) {
    result = socket.setRecvTos(true);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }

  auto initSockAndApplyOpts = [&]() -> quic::Expected<void, QuicError> {
    auto initResult = socket.init(sockFamily);
    if (!initResult) {
      return quic::make_unexpected(initResult.error());
    }
    auto applyResult = applySocketOptions(
        socket,
        options,
        sockFamily,
        folly::SocketOptionKey::ApplyPos::PRE_BIND);
    if (!applyResult) {
      return quic::make_unexpected(applyResult.error());
    }
    return {};
  };

  if (localAddress.has_value()) {
    auto initResult = initSockAndApplyOpts();
    if (!initResult) {
      return quic::make_unexpected(initResult.error());
    }
    result = socket.bind(*localAddress);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }
  if (transportSettings.connectUDP) {
    auto initResult = initSockAndApplyOpts();
    if (!initResult) {
      return quic::make_unexpected(initResult.error());
    }
    result = socket.connect(peerAddress);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }
  if (!socket.isBound()) {
    auto addr = quic::SocketAddress(
        folly::IPAddress(peerAddress.getFamily() == AF_INET ? "0.0.0.0" : "::"),
        0);
    auto initResult = initSockAndApplyOpts();
    if (!initResult) {
      return quic::make_unexpected(initResult.error());
    }
    result = socket.bind(addr);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }
  // This is called before applySocketOptions to allow the configured socket
  // options to override the ToS value from transport settings. This is
  // necessary for applications that currently rely on configuring DSCP through
  // socket options directly.
  result = socket.setTosOrTrafficClass(socketTos);
  if (!result) {
    return quic::make_unexpected(result.error());
  }

  auto applyResult = applySocketOptions(
      socket, options, sockFamily, folly::SocketOptionKey::ApplyPos::POST_BIND);
  if (!applyResult) {
    return quic::make_unexpected(applyResult.error());
  }

#ifdef SO_NOSIGPIPE
  folly::SocketOptionKey nopipeKey = {SOL_SOCKET, SO_NOSIGPIPE};
  if (!options.count(nopipeKey)) {
    result = socket.applyOptions(
        {{nopipeKey, 1}}, folly::SocketOptionKey::ApplyPos::POST_BIND);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }
#endif

  if (mvfst_hook_on_socket_create) {
    mvfst_hook_on_socket_create(socket.getFD());
  }

  // never fragment, always turn off PMTU
  result = socket.setDFAndTurnOffPMTU();
  if (!result) {
    return quic::make_unexpected(result.error());
  }

  if (transportSettings.enableSocketErrMsgCallback) {
    result = socket.setErrMessageCallback(errMsgCallback);
    if (!result) {
      return quic::make_unexpected(result.error());
    }
  }

  socket.resumeRead(readCallback);
  return {};
}

void happyEyeballsStartSecondSocket(
    QuicClientConnectionState::HappyEyeballsState& happyEyeballsState) {
  MVCHECK(!happyEyeballsState.finished);

  happyEyeballsState.shouldWriteToSecondSocket = true;
}

void happyEyeballsOnDataReceived(
    QuicClientConnectionState& connection,
    QuicTimerCallback& connAttemptDelayTimeout,
    std::unique_ptr<QuicAsyncUDPSocket>& socket,
    const quic::SocketAddress& peerAddress) {
  if (connection.happyEyeballsState.finished) {
    return;
  }
  const bool firstSocketStillActive =
      connection.happyEyeballsState.shouldWriteToFirstSocket;
  const quic::SocketAddress firstPeerAddress = connection.peerAddress;
  connAttemptDelayTimeout.cancelTimerCallback();
  connection.happyEyeballsState.finished = true;
  connection.happyEyeballsState.shouldWriteToFirstSocket = true;
  connection.happyEyeballsState.shouldWriteToSecondSocket = false;

  bool firstAddressSuperseded = false;
  // If second socket won, update main socket, peer address and pathId
  if (connection.peerAddress.getFamily() != peerAddress.getFamily()) {
    MVCHECK(connection.happyEyeballsState.secondSocket);
    firstAddressSuperseded = firstSocketStillActive;
    socket.swap(connection.happyEyeballsState.secondSocket);
    connection.originalPeerAddress = peerAddress;
    connection.peerAddress = peerAddress;

    auto oldPathId = connection.currentPathId;
    // Add the path for the second socket. The first socket is handled below
    // where it is setup.
    auto localAddr = socket->address();
    MVCHECK(localAddr.has_value());
    auto& remoteAddr = peerAddress;
    auto addPathRes =
        connection.pathManager->addValidatedPath(localAddr.value(), remoteAddr);
    MVCHECK(!addPathRes.hasError(), addPathRes.error());
    connection.currentPathId = addPathRes.value();

    auto removePathRes = connection.pathManager->removePath(oldPathId);
    MVCHECK(!removePathRes.hasError(), removePathRes.error());
  }
  connection.happyEyeballsState.secondSocket->pauseRead();
  (void)connection.happyEyeballsState.secondSocket->close();
  connection.happyEyeballsState.secondSocket.reset();
  if (firstAddressSuperseded &&
      connection.happyEyeballsState.firstAddressSupersededCallback) {
    connection.happyEyeballsState.firstAddressSupersededCallback(
        firstPeerAddress);
  }
}

} // namespace quic
