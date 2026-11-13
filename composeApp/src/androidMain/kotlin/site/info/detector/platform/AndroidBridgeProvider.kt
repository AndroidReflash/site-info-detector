package site.info.detector.platform

import site.info.detector.platform.interfaces.BridgeProvider
import uniffi.android_bridge.DetectorBridge

class AndroidBridgeProvider : BridgeProvider {
    override val bridge: DetectorBridge by lazy { DetectorBridge() }
}
