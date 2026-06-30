package  org.open.kqunidbg.comm

class Version(full: String): Comparable<Version> {
    private val major: Int
    private val minor: Int
    private val patch: Int
    
    init {
        full.split(".").let {
            major = it[0].toInt()
            minor = it[1].toInt()
            patch = it[2].toInt()
        }
    }
    
    override fun compareTo(other: Version): Int = when {
        major != other.major -> major - other.major
        minor != other.minor -> minor - other.minor
        else -> patch - other.patch
    }
}