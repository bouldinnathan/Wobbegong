import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: window
    width: 920
    height: 720
    minimumWidth: 640
    minimumHeight: 520
    visible: true
    title: qsTr("Wobbegong Qt 6 Linux pre-probe")

    ScrollView {
        anchors.fill: parent
        contentWidth: availableWidth

        ColumnLayout {
            width: parent.width
            spacing: 14

            Label {
                Layout.fillWidth: true
                Layout.margins: 18
                text: qsTr("Synthetic Qt 6/QML Linux candidate pre-probe")
                font.pixelSize: 24
                font.bold: true
                wrapMode: Text.Wrap
                Accessible.role: Accessible.Heading
                Accessible.name: text
            }

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: 18
                Layout.rightMargin: 18
                text: controller.notice
                wrapMode: Text.Wrap
                Accessible.name: text
                Accessible.role: Accessible.StaticText
            }

            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 18
                Layout.rightMargin: 18
                title: qsTr("Synthetic profile lifecycle")
                Accessible.name: title

                ColumnLayout {
                    anchors.fill: parent

                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Lock: %1 · Approval: %2")
                            .arg(controller.lockState)
                            .arg(controller.approvalState)
                        Accessible.name: text
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: text.length > 0
                        text: controller.recoveryWarning
                        wrapMode: Text.Wrap
                        Accessible.name: text
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        Button {
                            text: qsTr("Create profile")
                            enabled: controller.sessionAvailable
                                && !controller.busy
                                && controller.lockState === "none"
                            Accessible.name: text
                            onClicked: controller.createProfile()
                        }
                        Button {
                            text: qsTr("Approve second device")
                            enabled: controller.sessionAvailable
                                && !controller.busy
                                && controller.lockState === "locked"
                                && controller.approvalState === "pending"
                            Accessible.name: text
                            onClicked: controller.approveSecondDevice()
                        }
                        Button {
                            text: qsTr("Unlock")
                            enabled: controller.sessionAvailable
                                && !controller.busy
                                && controller.lockState === "locked"
                                && controller.approvalState === "approved"
                            Accessible.name: text
                            onClicked: controller.unlockProfile()
                        }
                        Button {
                            text: qsTr("Lock and redact")
                            enabled: controller.sessionAvailable && !controller.locked
                            Accessible.name: text
                            onClicked: controller.lockProfile()
                        }
                        Button {
                            text: qsTr("Cancel pending call and lock")
                            enabled: controller.busy
                            Accessible.name: text
                            onClicked: controller.cancelPending()
                        }
                    }
                }
            }

            Loader {
                id: unlockedLoader
                objectName: "unlockedLoader"
                Layout.fillWidth: true
                active: !controller.locked
                sourceComponent: unlockedContent
            }

            Component {
                id: unlockedContent

                ColumnLayout {
                    objectName: "unlockedContent"
                    width: window.width
                    spacing: 12

                    GroupBox {
                        Layout.fillWidth: true
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        title: controller.communityTitle
                        Accessible.name: title

                        ColumnLayout {
                            anchors.fill: parent
                            Repeater {
                                model: controller.rooms
                                delegate: RowLayout {
                                    objectName: "roomDelegate"
                                    required property var modelData
                                    Layout.fillWidth: true
                                    Label {
                                        Layout.fillWidth: true
                                        text: qsTr("%1 — %2 unread")
                                            .arg(modelData.title)
                                            .arg(modelData.unreadCount)
                                        Accessible.name: text
                                    }
                                    Button {
                                        objectName: "roomSelectButton"
                                        text: qsTr("Select")
                                        Accessible.name: qsTr("Select %1")
                                            .arg(modelData.title)
                                        enabled: controller.sessionAvailable
                                            && !controller.busy
                                        onClicked: controller.selectRoom(
                                            modelData.selector)
                                    }
                                }
                            }
                        }
                    }

                    GroupBox {
                        Layout.fillWidth: true
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        title: qsTr("Bounded synthetic timeline")
                        Accessible.name: title

                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                Layout.fillWidth: true
                                visible: controller.roomSelected
                                text: qsTr("Selected: %1 — %2 unread")
                                    .arg(controller.selectedRoomTitle)
                                    .arg(controller.selectedRoomUnreadCount)
                                Accessible.name: text
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Button {
                                    objectName: "firstPageButton"
                                    text: qsTr("Load first 64 rows")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.loadFirstPage()
                                }
                                Button {
                                    objectName: "nextPageButton"
                                    text: qsTr("Load next 64 rows")
                                    enabled: controller.roomSelected
                                        && controller.pageHasMore
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.loadNextPage()
                                }
                                Label {
                                    Layout.fillWidth: true
                                    visible: controller.timeline.length > 0
                                    text: qsTr("Current page starts at %1; next is %2")
                                        .arg(controller.pageStart)
                                        .arg(controller.nextPageStart)
                                    Accessible.name: text
                                }
                            }
                            Repeater {
                                model: controller.timeline
                                delegate: Label {
                                    objectName: "timelineDelegate"
                                    required property var modelData
                                    Layout.fillWidth: true
                                    text: qsTr("%1: %2")
                                        .arg(modelData.ordinal)
                                        .arg(modelData.accessibleLabel)
                                    Accessible.name: modelData.accessibleLabel
                                }
                            }
                        }
                    }

                    GroupBox {
                        Layout.fillWidth: true
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        title: qsTr("Closed synthetic room search")
                        Accessible.name: title

                        ColumnLayout {
                            anchors.fill: parent
                            RowLayout {
                                Layout.fillWidth: true
                                ComboBox {
                                    id: searchTerm
                                    objectName: "searchTerm"
                                    model: ["status", "attachment", "retry"]
                                    Accessible.name: qsTr("Synthetic search term")
                                }
                                Button {
                                    objectName: "searchButton"
                                    text: qsTr("Search up to 20 rows")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.searchRoom(
                                        searchTerm.currentText)
                                }
                                Button {
                                    objectName: "markReadButton"
                                    text: qsTr("Mark selected room read")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.markRoomRead()
                                }
                            }
                            Repeater {
                                model: controller.searchResults
                                delegate: Label {
                                    objectName: "searchDelegate"
                                    required property var modelData
                                    Layout.fillWidth: true
                                    text: qsTr("%1: %2")
                                        .arg(modelData.ordinal)
                                        .arg(modelData.accessibleLabel)
                                    Accessible.name: modelData.accessibleLabel
                                }
                            }
                        }
                    }

                    GroupBox {
                        Layout.fillWidth: true
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        title: qsTr("Fixed local composer and attachment fixture")
                        Accessible.name: title

                        ColumnLayout {
                            anchors.fill: parent
                            Label {
                                Layout.fillWidth: true
                                text: qsTr("No text, path, file bytes, network transfer, or external work is accepted. Each advance is one manual synthetic state transition.")
                                wrapMode: Text.Wrap
                                Accessible.name: text
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Button {
                                    objectName: "composerPreviewButton"
                                    text: qsTr("Preview accessibility + 2 metadata")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.previewFixedComposer()
                                }
                                Button {
                                    objectName: "composerRetryPreviewButton"
                                    text: qsTr("Preview retry + document metadata")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.previewRetryPathComposer()
                                }
                                Button {
                                    objectName: "composerEmptyPreviewButton"
                                    text: qsTr("Preview empty status template")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.previewEmptyStatusComposer()
                                }
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: controller.composerTemplate.length > 0
                                text: qsTr("Composer template: %1; nothing sent")
                                    .arg(controller.composerTemplate)
                                Accessible.name: text
                            }
                            Repeater {
                                model: controller.composerAttachments
                                delegate: Label {
                                    objectName: "composerAttachmentDelegate"
                                    required property var modelData
                                    Layout.fillWidth: true
                                    text: qsTr("Queued metadata: %1 — %2 bytes — %3")
                                        .arg(modelData.displayName)
                                        .arg(modelData.declaredSizeBytes)
                                        .arg(modelData.mediaType)
                                    Accessible.name: text
                                }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Button {
                                    objectName: "startSuccessAttachmentButton"
                                    text: qsTr("Pick fixed image success path")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                        && !controller.attachmentPending
                                    Accessible.name: text
                                    onClicked: controller.startSuccessfulImageAttachment()
                                }
                                Button {
                                    objectName: "startFailureAttachmentButton"
                                    text: qsTr("Pick fixed document retry path")
                                    enabled: controller.roomSelected
                                        && controller.sessionAvailable
                                        && !controller.busy
                                        && !controller.attachmentPending
                                    Accessible.name: text
                                    onClicked: controller.startRetryableDocumentAttachment()
                                }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Button {
                                    objectName: "advanceAttachmentButton"
                                    text: qsTr("Advance 2,500 basis points")
                                    enabled: controller.attachmentPending
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.advanceAttachment()
                                }
                                Button {
                                    objectName: "cancelAttachmentButton"
                                    text: qsTr("Cancel synthetic attachment")
                                    enabled: controller.attachmentPending
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.cancelAttachmentRequest()
                                }
                                Button {
                                    objectName: "retryAttachmentButton"
                                    text: qsTr("Retry failed attachment once")
                                    enabled: controller.attachmentRetryable
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.retryAttachment()
                                }
                                Button {
                                    objectName: "refreshAttachmentButton"
                                    text: qsTr("Refresh retained state")
                                    enabled: controller.attachmentPresent
                                        && controller.sessionAvailable
                                        && !controller.busy
                                    Accessible.name: text
                                    onClicked: controller.refreshAttachment()
                                }
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: controller.attachmentPresent
                                text: qsTr("%1 — %2 bytes — %3 — state: %4")
                                    .arg(controller.attachmentDisplayName)
                                    .arg(controller.attachmentDeclaredSizeBytes)
                                    .arg(controller.attachmentMediaType)
                                    .arg(controller.attachmentStatus)
                                wrapMode: Text.Wrap
                                Accessible.name: text
                            }
                            ProgressBar {
                                objectName: "attachmentProgress"
                                Layout.fillWidth: true
                                visible: controller.attachmentPresent
                                from: 0
                                to: 10000
                                value: controller.attachmentProgressBasisPoints
                                Accessible.name: qsTr("Synthetic attachment progress: %1 of 10000 basis points")
                                    .arg(controller.attachmentProgressBasisPoints)
                            }
                            Label {
                                Layout.fillWidth: true
                                visible: controller.attachmentFailureCode.length > 0
                                text: qsTr("Accessible synthetic failure: %1; retry available: %2")
                                    .arg(controller.attachmentFailureCode)
                                    .arg(controller.attachmentRetryable ? qsTr("yes") : qsTr("no"))
                                wrapMode: Text.Wrap
                                Accessible.name: text
                            }
                        }
                    }

                    GroupBox {
                        Layout.fillWidth: true
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        title: qsTr("Contribution controls — permanently disabled")
                        Accessible.name: title

                        ColumnLayout {
                            anchors.fill: parent
                            Repeater {
                                model: controller.contributions
                                delegate: RowLayout {
                                    objectName: "contributionDelegate"
                                    required property var modelData
                                    Layout.fillWidth: true
                                    Label {
                                        Layout.fillWidth: true
                                        text: modelData.explanation
                                        wrapMode: Text.Wrap
                                        Accessible.name: text
                                    }
                                    Button {
                                        text: qsTr("Verify %1 disabled")
                                            .arg(modelData.resource)
                                        enabled: controller.sessionAvailable
                                            && !controller.busy
                                        Accessible.name: text
                                        onClicked: controller.verifyContributionDisabled(
                                            modelData.resource)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Label {
                Layout.fillWidth: true
                Layout.margins: 18
                text: qsTr("Both independent moratoria are active. This is not CXX-Qt evidence, framework selection, an installable client, or Linux support.")
                wrapMode: Text.Wrap
                font.italic: true
                Accessible.name: text
            }
        }
    }
}
