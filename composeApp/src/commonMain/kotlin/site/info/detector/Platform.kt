package site.info.detector

interface Platform {
    val name: String
}

expect fun getPlatform(): Platform
