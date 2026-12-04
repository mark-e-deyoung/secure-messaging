"""Exact patched Temurin 21 Linux x64 qualification archive.

Reuse the retained checksum-pinned archive installer; no arbitrary URL,
unqualified platform or relaxed runtime matching.
"""
import platform
import install_temurin as retained

if __name__=="__main__":
    if platform.system()!="Linux":
        raise SystemExit("Java 21 qualification is Linux-only")
    retained.VERSION="21.0.12.1+1"
    retained.BASE="https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/"
    retained.ASSETS={"Linux":("OpenJDK21U-jdk_x64_linux_hotspot_21.0.12.1_1.tar.gz","ce79869e1307ed8ee1e2baa86a412b1eb5b75d10a01006d788a6f968bcfaee94")}
    retained.main()
