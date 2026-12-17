TEMPLATE = app
TARGET = wobbegong-linux-qt6-fake-core-host

CONFIG += c++20 console warn_on
CONFIG -= app_bundle qt

SOURCES += ../fake_host.cpp

QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic
