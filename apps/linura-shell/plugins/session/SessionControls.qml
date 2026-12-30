import QtQuick
import QtQuick.Layouts
import org.linura.UI 1.0
import org.linura.ShellBridge 1.0
import "../power" as Power

ColumnLayout {
    id: root
    required property var controller
    property string idleAdvisory: qsTr("Compositor idle observation unavailable.")
    signal focusEntered(var item)
    spacing: theme.spacingMd

    LinuraTheme {
        id: theme
    }

    readonly property bool inputActive: visible && !!root.Window.window && root.Window.window.active
    Shortcut {
        sequence: "Ctrl+D"
        enabled: root.inputActive && !root.controller.busy && !root.controller.hasPending
        onActivated: displays.focusDisclosure()
    }
    Shortcut {
        sequence: "Ctrl+P"
        enabled: root.inputActive && !root.controller.busy && !root.controller.hasPending
        onActivated: power.focusPreview()
    }
    Shortcut {
        sequence: "Ctrl+R"
        enabled: root.inputActive && recovery.visible && recovery.enabled
        onActivated: recovery.forceActiveFocus(Qt.ShortcutFocusReason)
    }

    Connections {
        target: root.Window.window
        function onActiveChanged() {
            if (root.Window.window && !root.Window.window.active)
                root.controller.resetPresentation();
        }
        function onScreenChanged() {
            if (root.inputActive)
                root.controller.resetPresentation();
        }
    }

    Connections {
        target: root.controller
        function onContextInvalidated() {
            if (forgetDialog.opened)
                forgetDialog.reject();
        }
    }

    LinuraDivider {
        Layout.fillWidth: true
    }

    LinuraText {
        Layout.fillWidth: true
        text: qsTr("Session security")
        role: "title"
        Accessible.name: text
    }

    LinuraText {
        Layout.fillWidth: true
        text: root.controller.hasPending ? qsTr("Ctrl+R focuses recovery.") : qsTr("Ctrl+D focuses displays. Ctrl+P focuses power.")
        muted: true
        role: "caption"
        wrapMode: Text.Wrap
        Accessible.name: text
    }

    LinuraButton {
        Layout.fillWidth: true
        text: qsTr("Lock session")
        enabled: !root.controller.busy && !root.controller.hasPending
        onClicked: root.controller.request(SessionController.Lock)
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
        Accessible.description: qsTr("Request a native purpose-bound confirmation and independently verified managed lock.")
    }

    LinuraStatus {
        Layout.fillWidth: true
        visible: root.controller.busy || root.controller.hasPending
        text: root.controller.busy ? qsTr("Checking with Control…") : qsTr("Recovery needs attention")
        tone: root.controller.busy ? "accent" : "warning"
    }

    LinuraText {
        Layout.fillWidth: true
        text: root.controller.statusText
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.StaticText
        Accessible.name: text
    }

    LinuraText {
        Layout.fillWidth: true
        visible: root.controller.requestId.length > 0
        text: qsTr("Retained request: %1").arg(root.controller.requestId)
        role: "caption"
        wrapMode: Text.WrapAnywhere
        Accessible.name: text
    }

    LinuraButton {
        id: recovery
        objectName: "sessionRecovery"
        Layout.fillWidth: true
        visible: root.controller.hasPending
        enabled: !root.controller.busy && root.controller.requestId.length > 0
        text: qsTr("Check recovery — never repeat action")
        onClicked: root.controller.recover()
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
    }

    LinuraButton {
        id: forgetButton
        Layout.fillWidth: true
        visible: root.controller.hasPending
        enabled: !root.controller.busy
        text: qsTr("Forget local tracking…")
        onClicked: forgetDialog.open()
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
        Accessible.description: qsTr("Does not cancel a durable request, unlock the session, or release a native power fence.")
    }

    DisplayControls {
        id: displays
        Layout.fillWidth: true
        controller: root.controller
        onFocusEntered: item => root.focusEntered(item)
    }

    Power.PowerControls {
        id: power
        Layout.fillWidth: true
        controller: root.controller
        idleAdvisory: root.idleAdvisory
        onFocusEntered: item => root.focusEntered(item)
    }

    LinuraText {
        Layout.fillWidth: true
        text: qsTr("Protective pre-sleep locking is an explicit permission for this login only. These controls first secure your session, then require separate owner authentication in the native locker. They never unlock or authorize sleep. If protection fails, a closed laptop may stay awake: keep it ventilated.")
        wrapMode: Text.WordWrap
        Accessible.name: text
    }

    LinuraButton {
        Layout.fillWidth: true
        text: qsTr("Allow protective locking…")
        enabled: !root.controller.busy && !root.controller.hasPending
        onClicked: root.controller.request(SessionController.EnableProtectiveLock)
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
        Accessible.description: qsTr("Secure this session, then authenticate as its owner to allow protective locking before trusted native sleep entries for this login. Does not authorize sleep or unlock.")
    }

    LinuraButton {
        Layout.fillWidth: true
        text: qsTr("Revoke protective locking…")
        enabled: !root.controller.busy && !root.controller.hasPending
        onClicked: root.controller.request(SessionController.RevokeProtectiveLock)
        onActiveFocusChanged: if (activeFocus)
            root.focusEntered(this)
        Accessible.name: text
        Accessible.description: qsTr("Secure this session, then authenticate as its owner to revoke this login's protective-lock permission. Does not unlock or authorize sleep.")
    }

    LinuraText {
        Layout.fillWidth: true
        objectName: "nativeIdleDiagnostic"
        text: root.controller.nativeIdleStatusText
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.StaticText
        Accessible.name: text
        Accessible.description: qsTr("Read-only native logind idle hint. Never current secure-lock coverage, activity proof, or authorization.")
    }

    LinuraText {
        Layout.fillWidth: true
        objectName: "nativeSleepDiagnostic"
        text: root.controller.nativeSleepStatusText
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.StaticText
        Accessible.name: text
        Accessible.description: qsTr("Read-only historical sleep diagnostics. Never proof that the computer is asleep or presently protected.")
    }

    LinuraDialog {
        id: forgetDialog
        width: Math.max(0, Math.min(root.width, 360))
        onAccepted: root.controller.forgetTracking()
        onClosed: if (forgetButton.visible)
            forgetButton.forceActiveFocus(Qt.OtherFocusReason)
        onOpened: cancelForget.forceActiveFocus(Qt.TabFocusReason)

        contentItem: ColumnLayout {
            spacing: theme.spacingMd
            LinuraText {
                Layout.fillWidth: true
                text: qsTr("Forget only the local request tracker? This does not cancel an uncertain operation, unlock the session, or release a native power fence. Keep the request ID for durable recovery.")
                wrapMode: Text.WordWrap
                Accessible.name: text
            }
            LinuraButton {
                id: cancelForget
                Layout.fillWidth: true
                text: qsTr("Keep tracking")
                onClicked: forgetDialog.reject()
                Accessible.name: text
            }
            LinuraButton {
                Layout.fillWidth: true
                text: qsTr("Forget local tracking only")
                onClicked: forgetDialog.accept()
                Accessible.name: text
            }
        }
    }
}
