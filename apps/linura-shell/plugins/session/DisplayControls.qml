import QtQuick
import QtQuick.Layouts
import org.linura.UI 1.0

ColumnLayout {
    id: root
    required property var controller
    signal focusEntered(var item)
    readonly property bool available: !controller.busy && !controller.hasPending && !controller.displayBusy
    property bool expanded: false
    spacing: theme.spacingSm

    LinuraTheme {
        id: theme
    }

    function focusDisclosure() {
        disclosure.forceActiveFocus(Qt.ShortcutFocusReason);
    }

    // A non-interactive, window-local OSD for browsing advertised modes.
    // It never owns focus or claims a native result. Keep the opposite edge
    // free for the focused control even in a short, scrolled overlay.
    LinuraSurface {
        id: previewOsd
        objectName: "displayPreviewOsd"
        parent: root.Window.window ? root.Window.window.contentItem : null
        z: 1
        enabled: false
        visible: hidePreview.running && root.expanded && root.visible && !!parent && !!root.Window.window && root.Window.window.active && parent.height > height * 3 && !root.controller.busy && !root.controller.hasPending
        level: "elevated"
        width: parent ? Math.max(0, parent.width - theme.spacingLg * 2) : 0
        height: previewText.implicitHeight + theme.spacingSm * 2
        x: theme.spacingLg
        property bool atTop: false
        y: !parent || atTop ? theme.spacingSm : parent.height - height - theme.spacingSm

        LinuraText {
            id: previewText
            anchors.centerIn: parent
            width: Math.max(0, parent.width - theme.spacingMd * 2)
            wrapMode: Text.Wrap
            Accessible.name: text
        }
        Timer {
            id: hidePreview
            interval: 1800
            onTriggered: previewText.text = ""
        }
    }

    function preview(button, mode) {
        if (!root.available || !root.expanded || !previewOsd.parent)
            return;
        previewOsd.atTop = button.mapToItem(previewOsd.parent, 0, 0).y > previewOsd.parent.height / 2;
        previewText.text = qsTr("Preview only · %1").arg(mode);
        hidePreview.restart();
    }

    Connections {
        target: root.Window.window
        function onActiveChanged() {
            hidePreview.stop();
        }
    }

    function dismiss() {
        hidePreview.stop();
        request.clear();
        expanded = false;
    }

    Connections {
        target: root.controller
        function onContextInvalidated() {
            root.dismiss();
        }
    }

    LinuraButton {
        id: disclosure
        objectName: "displayDisclosure"
        Layout.fillWidth: true
        text: root.expanded ? qsTr("Hide displays and devices") : qsTr("Displays and devices")
        enabled: !root.controller.busy && !root.controller.hasPending
        onClicked: {
            if (!enabled)
                return;
            if (root.expanded) {
                root.dismiss();
                root.controller.dismissDisplayReport();
            } else {
                root.expanded = true;
                root.controller.refreshDisplays();
            }
        }
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
        Accessible.description: qsTr("Inspect display modes and check a retained request. No layout changes.")
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: root.expanded
        spacing: theme.spacingSm

        LinuraText {
            Layout.fillWidth: true
            text: qsTr("Display preview")
            role: "title"
            Accessible.name: text
        }
        LinuraText {
            Layout.fillWidth: true
            objectName: "displayReport"
            text: root.controller.displayStatus
            wrapMode: Text.Wrap
            Accessible.name: text
            Accessible.role: Accessible.StaticText
        }
        LinuraButton {
            Layout.fillWidth: true
            text: qsTr("Refresh displays")
            enabled: root.available
            onClicked: {
                hidePreview.stop();
                root.controller.refreshDisplays();
            }
            onActiveFocusChanged: if (activeFocus)
                root.focusEntered(this)
            Accessible.name: text
        }

        Repeater {
            model: root.controller.displayOutputs
            delegate: ColumnLayout {
                id: output
                required property var modelData
                required property int index
                property int selected: Math.max(0, modelData.modes.indexOf(modelData.current))
                Layout.fillWidth: true
                spacing: theme.spacingXs

                LinuraDivider {
                    Layout.fillWidth: true
                }
                LinuraText {
                    Layout.fillWidth: true
                    text: qsTr("Output %1 · %2").arg(output.index + 1).arg(output.modelData.summary)
                    wrapMode: Text.Wrap
                    Accessible.name: text
                }
                LinuraText {
                    Layout.fillWidth: true
                    role: "caption"
                    text: output.modelData.canDisable ? qsTr("Supports disabling") : qsTr("Cannot be disabled")
                    Accessible.name: text
                    wrapMode: Text.Wrap
                }
                LinuraText {
                    Layout.fillWidth: true
                    objectName: "modePreview"
                    text: qsTr("Advertised mode %1 of %2 · %3").arg(output.selected + 1).arg(output.modelData.modes.length).arg(output.modelData.modes[output.selected])
                    wrapMode: Text.Wrap
                    Accessible.name: text
                }
                RowLayout {
                    Layout.fillWidth: true
                    visible: output.modelData.modes.length > 1
                    Repeater {
                        model: [-1, 1]
                        delegate: LinuraButton {
                            required property int modelData
                            Layout.fillWidth: true
                            Layout.preferredWidth: 1
                            text: modelData < 0 ? qsTr("Previous") : qsTr("Next")
                            Accessible.name: qsTr("%1 mode for output %2").arg(text).arg(output.index + 1)
                            Accessible.description: qsTr("Preview only. The display stays unchanged.")
                            enabled: root.available
                            onClicked: {
                                output.selected = (output.selected + modelData + output.modelData.modes.length) % output.modelData.modes.length;
                                root.preview(this, output.modelData.modes[output.selected]);
                            }
                            onActiveFocusChanged: if (activeFocus)
                                root.focusEntered(this)
                        }
                    }
                }
            }
        }

        LinuraText {
            Layout.fillWidth: true
            text: qsTr("Layout changes are unavailable. Browsing modes never applies a change.")
            wrapMode: Text.Wrap
            muted: true
            Accessible.name: text
        }
        LinuraTextField {
            id: request
            objectName: "displayRequest"
            Layout.fillWidth: true
            maximumLength: 128
            placeholderText: qsTr("Retained display request ID")
            accessibleDescription: qsTr("Enter the full request:v010:display-layout: identifier to inspect history without replay.")
            onActiveFocusChanged: if (activeFocus)
                root.focusEntered(this)
            onAccepted: if (inspect.enabled)
                inspect.clicked()
        }
        LinuraButton {
            id: inspect
            objectName: "inspectDisplay"
            Layout.fillWidth: true
            enabled: root.available && request.text.length > 0
            text: qsTr("Check display history")
            onClicked: {
                hidePreview.stop();
                root.controller.inspectDisplayRequest(request.text);
            }
            onActiveFocusChanged: if (activeFocus)
                root.focusEntered(this)
            Accessible.name: text
        }
        LinuraDivider {
            Layout.fillWidth: true
        }
        LinuraText {
            Layout.fillWidth: true
            text: qsTr("Hardware brightness and removable storage controls are unavailable in this build. Device presence is unknown.")
            wrapMode: Text.Wrap
            Accessible.name: text
        }
    }
}
