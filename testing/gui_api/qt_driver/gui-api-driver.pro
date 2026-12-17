QT += core gui qml quick quickcontrols2
CONFIG += c++20 console warn_on
CONFIG -= app_bundle
TEMPLATE = app
TARGET = gui-api-qt-driver
INCLUDEPATH += ../../../clients/linux-qt6-qml-spike/src
SOURCES += \
    main.cpp \
    ../../../clients/linux-qt6-qml-spike/src/controller.cpp \
    ../../../clients/linux-qt6-qml-spike/src/core_session.cpp \
    ../../../clients/linux-qt6-qml-spike/src/protocol.cpp \
    ../../../clients/linux-qt6-qml-spike/src/protocol_v3.cpp
HEADERS += \
    ../../../clients/linux-qt6-qml-spike/src/controller.h \
    ../../../clients/linux-qt6-qml-spike/src/core_session.h \
    ../../../clients/linux-qt6-qml-spike/src/protocol.h \
    ../../../clients/linux-qt6-qml-spike/src/protocol_v3.h
RESOURCES += ../../../clients/linux-qt6-qml-spike/qml.qrc
QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic
