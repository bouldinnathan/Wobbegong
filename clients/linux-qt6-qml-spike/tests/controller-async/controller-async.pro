QT += core

TEMPLATE = app
TARGET = wobbegong-linux-qt6-controller-async-tests

CONFIG += c++20 console warn_on
CONFIG -= app_bundle

INCLUDEPATH += ../../src

SOURCES += \
    ../../src/controller.cpp \
    ../../src/core_session.cpp \
    ../../src/protocol.cpp \
    ../../src/protocol_v3.cpp \
    ../controller_async_tests.cpp

HEADERS += \
    ../../src/controller.h \
    ../../src/core_session.h \
    ../../src/protocol.h \
    ../../src/protocol_v3.h

QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic
DEFINES += QT_NO_CAST_FROM_ASCII QT_NO_CAST_TO_ASCII QT_NO_URL_CAST_FROM_STRING \
    WOBBEGONG_QT_ASYNC_TESTING
