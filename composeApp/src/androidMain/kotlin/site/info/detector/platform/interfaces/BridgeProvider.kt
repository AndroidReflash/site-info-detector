package site.info.detector.platform.interfaces

import uniffi.android_bridge.DetectorBridge

interface BridgeProvider {
    val bridge: DetectorBridge
}
