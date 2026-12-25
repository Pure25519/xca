# connections are counted by the IPv4 address or the IPv6 /64 of the peer
add_executable(peer_group_test ${SERVER_DIR}/test/peer_group.cpp)
target_include_directories(peer_group_test PRIVATE ${SERVER_DIR})
target_link_libraries(peer_group_test ${ASAN_LIB})
add_dependencies(tests peer_group_test)
add_test(NAME test_server_peer_group COMMAND peer_group_test)
ServerTest(test_server_peer_group)
