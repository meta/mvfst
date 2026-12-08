# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

if(NOT BUILD_TESTS)
  return()
endif()

quic_add_test(TARGET QuicClientTransportTest
  SOURCES
  QuicClientTransportTest.cpp
  DEPENDS
  Folly::folly
  ${LIBGMOCK_LIBRARIES}
  mvfst_client_client
  mvfst_fizz_client_handshake
  mvfst_codec_types
  mvfst_folly_utils
  mvfst_priority_http_priority_queue_with_broker
  mvfst_server_server
  mvfst_test_utils
)
