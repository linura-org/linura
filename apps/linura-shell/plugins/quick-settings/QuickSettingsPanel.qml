import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Wayland
import org.linura.UI 1.0
import "../session" as Session
import org.linura.ShellBridge 1.0
import "../network" as Network

PanelWindow {
    id: root

    property var targetScreen: Quickshell.screens.length > 0 ? Quickshell.screens[0] : null
    screen: root.targetScreen

    required property var controller
    required property var sessionController
    property string idleAdvisory: qsTr("Compositor idle observation unavailable.")
    property int topInset: 0
    readonly property int availableOverlayHeight: root.targetScreen
        ? Math.max(theme.controlMd, root.targetScreen.height - root.topInset - theme.spacingLg * 2)
        : 520
    readonly property int availableOverlayWidth: root.targetScreen
        ? Math.max(theme.controlMd, root.targetScreen.width - theme.spacingLg * 2)
        : 360
    property bool opened: false
    property int draftVolume: controller.volumePercent
    property bool draftDirty: false

    signal closeRequested()
    signal controlCenterRequested()

    visible: opened
    implicitWidth: Math.min(360, root.availableOverlayWidth)
    implicitHeight: Math.min(quickColumn.implicitHeight + theme.spacingXl * 2, root.availableOverlayHeight)
    color: "transparent"
    exclusionMode: ExclusionMode.Ignore

    anchors {
        top: true
        right: true
    }

    margins {
        top: root.topInset + theme.spacingLg
        right: theme.spacingLg
    }

    WlrLayershell.namespace: "linura-quick-settings"
    WlrLayershell.layer: WlrLayer.Overlay
    WlrLayershell.keyboardFocus: opened
        ? WlrKeyboardFocus.OnDemand
        : WlrKeyboardFocus.None

    NetworkOverviewController {
        id: networkOverview
        active: root.opened
    }

    LinuraTheme {
        id: theme
    }

    function stateTone(state) {
        if (state === "ready")
            return "success"
        if (state === "loading" || state === "applying")
            return "accent"
        if (state === "stale" || state === "unavailable")
            return "warning"
        return "danger"
    }

    function resetDraft() {
        draftDirty = false
        controller.cancelVolumeDraft()
        draftVolume = Math.min(100, controller.volumePercent)
    }

    function closePanel() {
        resetDraft()
        closeRequested()
    }

    function ensureVisible(item) {
        if (!opened || !item || !item.activeFocus)
            return

        Qt.callLater(function() {
            if (!root.opened || !item.activeFocus)
                return
            const point = item.mapToItem(quickViewport.contentItem, 0, 0)
            const margin = theme.spacingMd
            const top = Math.max(0, point.y - margin)
            const bottom = point.y + item.height + margin
            const maximum = Math.max(0, quickViewport.contentHeight - quickViewport.height)
            if (top < quickViewport.contentY)
                quickViewport.contentY = Math.max(0, Math.min(maximum, top))
            else if (bottom > quickViewport.contentY + quickViewport.height)
                quickViewport.contentY = Math.max(0, Math.min(maximum, bottom - quickViewport.height))
        })
    }

    onOpenedChanged: {
        if (opened) {
            resetDraft()
            Qt.callLater(function() {
                if (root.opened)
                    closeButton.forceActiveFocus(Qt.TabFocusReason)
            })
        } else {
            draftDirty = false
            controller.cancelVolumeDraft()
        }
    }

    Connections {
        target: controller

        function onSnapshotChanged() {
            if (!root.draftDirty)
                root.draftVolume = Math.min(100, controller.volumePercent)
        }

        function onStateChanged() {
            if (controller.state === "ready" && !root.draftDirty)
                root.draftVolume = Math.min(100, controller.volumePercent)
        }
    }

    Shortcut {
        sequence: "Escape"
        enabled: root.opened
        onActivated: root.closePanel()
    }

    LinuraSurface {
        anchors.fill: parent
        level: "background"
        cornerRadius: theme.radiusXl

        Flickable {
            id: quickViewport
            anchors.fill: parent
            clip: true
            contentWidth: width
            contentHeight: quickColumn.implicitHeight + theme.spacingXl * 2
            boundsBehavior: Flickable.StopAtBounds
            flickableDirection: Flickable.VerticalFlick
            interactive: contentHeight > height

            ColumnLayout {
                id: quickColumn
                x: theme.spacingXl
                y: theme.spacingXl
                width: Math.max(0, quickViewport.width - theme.spacingXl * 2)
                spacing: theme.spacingLg

            RowLayout {
                Layout.fillWidth: true

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: theme.spacingXs

                    LinuraText {
                        text: qsTr("Quick Settings")
                        role: "display"
                        Accessible.name: text
                    }

                    LinuraText {
                        Layout.fillWidth: true
                        text: qsTr("Authoritative current-session controls")
                        muted: true
                        elide: Text.ElideRight
                        Accessible.name: text
                    }
                }

                LinuraButton {
                    id: closeButton
                    text: qsTr("Close")
                    onClicked: root.closePanel()
                    Accessible.name: qsTr("Close Quick Settings")
                    onActiveFocusChanged: root.ensureVisible(closeButton)
                }
            }

            LinuraSurface {
                Layout.fillWidth: true
                implicitHeight: audioColumn.implicitHeight + theme.spacingXl * 2

                ColumnLayout {
                    id: audioColumn
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: theme.spacingXl
                    spacing: theme.spacingMd

                    RowLayout {
                        Layout.fillWidth: true

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: theme.spacingXs

                            LinuraText {
                                text: qsTr("Audio output")
                                role: "title"
                                Accessible.name: text
                            }

                            LinuraText {
                                Layout.fillWidth: true
                                text: controller.sinkName
                                muted: true
                                elide: Text.ElideRight
                                Accessible.name: qsTr("Current audio output: %1").arg(text)
                            }
                        }

                        LinuraText {
                            text: qsTr("%1%").arg(root.draftVolume)
                            role: "title"
                            Accessible.name: qsTr("Selected volume %1 percent").arg(root.draftVolume)
                        }
                    }

                    LinuraSlider {
                        id: volumeSlider
                        Layout.fillWidth: true
                        from: 0
                        to: 100
                        stepSize: 1
                        value: root.draftVolume
                        enabled: controller.canApply && !controller.busy

                        Accessible.name: qsTr("Output volume")
                        Accessible.description: qsTr("Apply uses fresh authoritative preconditions and independent verification.")
                        onActiveFocusChanged: root.ensureVisible(volumeSlider)

                        onPressedChanged: {
                            if (pressed) {
                                controller.beginVolumeDraft()
                            } else if (!root.draftDirty) {
                                controller.cancelVolumeDraft()
                            }
                        }

                        onMoved: {
                            if (!root.draftDirty)
                                controller.beginVolumeDraft()
                            root.draftDirty = true
                            root.draftVolume = Math.round(value)
                        }

                        Keys.onLeftPressed: event => {
                            controller.beginVolumeDraft()
                            root.draftDirty = true
                            root.draftVolume = Math.max(0, root.draftVolume - 1)
                            event.accepted = true
                        }

                        Keys.onRightPressed: event => {
                            controller.beginVolumeDraft()
                            root.draftDirty = true
                            root.draftVolume = Math.min(100, root.draftVolume + 1)
                            event.accepted = true
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true

                        LinuraText {
                            Layout.fillWidth: true
                            text: controller.muted ? qsTr("Muted") : qsTr("Output active")
                            role: "caption"
                            muted: true
                            Accessible.name: text
                        }

                        LinuraButton {
                            id: applyButton
                            text: qsTr("Apply")
                            highlighted: true
                            enabled: controller.canCommitDraft
                                && root.draftDirty
                                && root.draftVolume !== controller.volumePercent
                            onClicked: {
                                root.draftDirty = false
                                controller.setVolume(root.draftVolume)
                            }
                            Accessible.name: qsTr("Apply selected output volume")
                            onActiveFocusChanged: root.ensureVisible(applyButton)
                        }
                    }
                }
            }

            LinuraStatus {
                Layout.fillWidth: true
                text: controller.statusText
                tone: root.stateTone(controller.state)
                Accessible.name: qsTr("%1. Observation %2, %3.")
                    .arg(controller.statusText)
                    .arg(controller.authority)
                    .arg(controller.freshness)
            }

            RowLayout {
                Layout.fillWidth: true

                LinuraButton {
                    id: refreshButton
                    text: qsTr("Refresh")
                    enabled: !controller.busy
                    onClicked: controller.refresh()
                    Accessible.name: qsTr("Refresh authoritative audio state")
                    onActiveFocusChanged: root.ensureVisible(refreshButton)
                }

                Item {
                    Layout.fillWidth: true
                }

                LinuraButton {
                    id: controlCenterButton
                    text: qsTr("Control Center")
                    onClicked: root.controlCenterRequested()
                    Accessible.name: qsTr("Open Control Center details")
                    onActiveFocusChanged: root.ensureVisible(controlCenterButton)
                }
            }

            Network.NetworkStatusCard {
                Layout.fillWidth: true
                controller: networkOverview
                onRevealRequested: item => root.ensureVisible(item)
            }

            Session.SessionControls {
                Layout.fillWidth: true
                controller: root.sessionController
                idleAdvisory: root.idleAdvisory
                onFocusEntered: item => root.ensureVisible(item)
            }

            LinuraText {
                Layout.fillWidth: true
                text: qsTr("Quick Settings is a client of the same registered Session1 volume operation. It cannot choose operation class, policy, risk, provider, or executor authority.")
                role: "caption"
                muted: true
                wrapMode: Text.WordWrap
                Accessible.name: text
            }
        }
        }
    }
}
