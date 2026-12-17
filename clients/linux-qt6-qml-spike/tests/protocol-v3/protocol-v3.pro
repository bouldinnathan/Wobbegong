QT += core
CONFIG += c++20 console warn_on
CONFIG -= app_bundle

TEMPLATE = app
TARGET = wobbegong-linux-qt6-protocol-v3-tests

INCLUDEPATH += ../../src

SOURCES += \
    ../../src/protocol.cpp \
    ../../src/protocol_v3.cpp \
    ../protocol_v3_tests.cpp

HEADERS += \
    ../../src/protocol.h \
    ../../src/protocol_v3.h

QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic
DEFINES += QT_NO_CAST_FROM_ASCII QT_NO_CAST_TO_ASCII QT_NO_URL_CAST_FROM_STRING
