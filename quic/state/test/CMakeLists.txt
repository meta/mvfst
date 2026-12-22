# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

if(NOT BUILD_TESTS)
  return()
endif()

quic_add_test(TARGET StateMachineTest
  SOURCES
  StateDataTest.cpp
  DEPENDS
  Folly::folly
  mvfst_state_quic_state_machine
  mvfst_test_utils
)

quic_add_test(TARGET QuicStreamFunctionsTest
  SOURCES
  QuicStreamFunctionsTest.cpp
  DEPENDS
  mvfst_client_client
  mvfst_server_server
  mvfst_state_stream_functions
  mvfst_test_utils
)

quic_add_test(TARGET ReceivedPacketObserverFunctionsTest
  SOURCES
  ReceivedPacketObserverFunctionsTest.cpp
  DEPENDS
  mvfst_server_server
  mvfst_state_received_packet_observer_functions
  mvfst_state_stream_functions
)

quic_add_test(TARGET QuicStreamManagerTest
  SOURCES
  QuicStreamManagerTest.cpp
  DEPENDS
  mvfst_client_client
  mvfst_server_server
  mvfst_state_stream_functions
  mvfst_test_utils
)

quic_add_test(TARGET AckHandlersTest
  SOURCES
  AckEventTestUtil.cpp
  AckHandlersTest.cpp
  DEPENDS
  mvfst_server_server
  mvfst_state_quic_state_machine
  mvfst_state_ack_handler
  mvfst_test_utils
)

quic_add_test(TARGET OutstandingPacketTest
  SOURCES
  OutstandingPacketTest.cpp
  DEPENDS
  mvfst_test_utils
)

quic_add_test(TARGET QuicStateFunctionsTest
  SOURCES
  QuicStateFunctionsTest.cpp
  DEPENDS
  mvfst_server_server
  mvfst_test_utils
  mvfst_state_state_functions
)

quic_add_test(TARGET QuicPacingFunctionsTest
  SOURCES
  QuicPacingFunctionsTest.cpp
  DEPENDS
  mvfst_state_pacing_functions
)

quic_add_test(TARGET TimestampFrameFunctionsTest
  SOURCES
  TimestampFrameFunctionsTest.cpp
  DEPENDS
  mvfst_state_timestamp_frame_functions
)

quic_add_test(TARGET QuicTransportSettingsFunctionsTest
  SOURCES
  TransportSettingsFunctionsTest.cpp
  DEPENDS
  mvfst_test_utils
  mvfst_state_transport_settings_functions
)

quic_add_test(TARGET EcnTruncationIntegrationTest
  SOURCES
  EcnTruncationIntegrationTest.cpp
  DEPENDS
  mvfst_congestion_control_ecn_l4s_tracker
  mvfst_server_server
  mvfst_state_ack_handler
  mvfst_state_quic_state_machine
  mvfst_test_utils
)
