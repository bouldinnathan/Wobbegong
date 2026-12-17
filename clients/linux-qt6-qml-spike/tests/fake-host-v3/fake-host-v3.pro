CONFIG += c++20 console warn_on
CONFIG -= app_bundle qt

TEMPLATE = app
TARGET = wobbegong-linux-qt6-fake-core-host-v3

SOURCES += ../fake_host_v3.cpp

QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic
