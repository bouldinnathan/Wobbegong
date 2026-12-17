TEMPLATE = subdirs
CONFIG += ordered

SUBDIRS += app protocol_tests protocol_v3_tests fake_host fake_host_v3 core_session_tests controller_async_tests

protocol_tests.subdir = tests
protocol_tests.depends = app

protocol_v3_tests.subdir = tests/protocol-v3
protocol_v3_tests.depends = app

fake_host.subdir = tests/fake-host
fake_host.depends = protocol_v3_tests

fake_host_v3.subdir = tests/fake-host-v3
fake_host_v3.depends = fake_host

core_session_tests.subdir = tests/core-session
core_session_tests.depends = fake_host_v3

controller_async_tests.subdir = tests/controller-async
controller_async_tests.depends = fake_host_v3
