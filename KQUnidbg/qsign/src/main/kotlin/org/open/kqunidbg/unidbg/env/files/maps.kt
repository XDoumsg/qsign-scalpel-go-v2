package org.open.kqunidbg.unidbg.env.files

fun fetchMaps(): ByteArray {
    return """
        12c00000-52c00000 rw-p 00000000 00:00 0                                  [anon:dalvik-main space (region space)]
        70834000-70835000 rw-p 00000000 00:00 0                                  [anon:.bss]
        7089c000-7089d000 rw-p 00000000 00:00 0                                  [anon:.bss]
        708e2000-708e3000 rw-p 00000000 00:00 0                                  [anon:.bss]
        70904000-70905000 rw-p 00000000 00:00 0                                  [anon:.bss]7248c000-7248d000 rw-p 00000000 00:00 0                                  [anon:.bss]
        725d5000-725d6000 rw-p 00000000 00:00 0                                  [anon:.bss]
        725e6000-725e7000 rw-p 00000000 00:00 0                                  [anon:.bss]
        72655000-72656000 rw-p 00000000 00:00 0                                  [anon:.bss]
        7267a000-7267b000 rw-p 00000000 00:00 0                                  [anon:.bss]
        727c6000-727c7000 rw-p 00000000 00:00 0                                  [anon:.bss]
        727d2000-727d4000 rw-p 00000000 00:00 0                                  [anon:dalvik-non moving space]
        727d4000-767d2000 ---p 00000000 00:00 0                                  [anon:dalvik-non moving space]
        767d2000-967d2000 rw-p 00000000 00:00 0                                  [anon:dalvik-free list large object space]
        967d2000-987d2000 r--s 00000000 00:01 12269169                           /memfd:jit-cache (deleted)
        987d2000-9a7d2000 r-xs 02000000 00:01 12269169                           /memfd:jit-cache (deleted)
        ebad6000-ebad7000 ---p 00000000 00:00 0                                  [anon:dalvik-Sentinel fault page]
        5a8c944000-5a8c946000 r--p 00000000 fe:02 205                            /system/bin/app_process64
        5a8c946000-5a8c947000 r-xp 00002000 fe:02 205                            /system/bin/app_process64
        5a8c947000-5a8c948000 r--p 00003000 fe:02 205                            /system/bin/app_process64
        7703c94000-77055dd000 r--s 00000000 07:78 14                             /apex/com.android.i18n/etc/icu/icudt70l.dat
        7705bb5000-7705eb5000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        77065fc000-7706672000 r--s 00000000 07:70 18                             /apex/com.android.tzdata/etc/tz/tzdata
        7706672000-77067d1000 r--s 00075000 fe:02 192                            /system/app/miuix/miuix.apk
        7706891000-77068ec000 r--p 00000000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        77068ec000-7706969000 r-xp 0005b000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        7706969000-77069c6000 --xp 000d8000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        77069c6000-77069cb000 r-xp 00135000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        77069cb000-77069db000 r--p 0013a000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        77069db000-77069dc000 rw-p 00149000 fe:1d 29                             /apex/com.android.conscrypt/lib64/libcrypto.so
        77069dc000-77069e2000 rw-p 00000000 00:00 0                              [anon:.bss]
        7706a08000-7706a24000 r--p 00000000 fe:1d 31                             /apex/com.android.conscrypt/lib64/libssl.so
        7706a24000-7706a62000 r-xp 0001c000 fe:1d 31                             /apex/com.android.conscrypt/lib64/libssl.so
        7706a62000-7706a65000 r--p 0005a000 fe:1d 31                             /apex/com.android.conscrypt/lib64/libssl.so
        7706a65000-7706a66000 rw-p 0005c000 fe:1d 31                             /apex/com.android.conscrypt/lib64/libssl.so
        7706a84000-7706ace000 r--p 00000000 fe:1d 28                             /apex/com.android.conscrypt/lib64/libc++.so
        7706ace000-7706b30000 r-xp 0004a000 fe:1d 28                             /apex/com.android.conscrypt/lib64/libc++.so
        7706b30000-7706b37000 r--p 000ac000 fe:1d 28                             /apex/com.android.conscrypt/lib64/libc++.so
        7706b37000-7706b38000 rw-p 000b2000 fe:1d 28                             /apex/com.android.conscrypt/lib64/libc++.so
        7706b38000-7706b3b000 rw-p 00000000 00:00 0                              [anon:.bss]
        7706b58000-7706b74000 r--p 00000000 fe:1d 30                             /apex/com.android.conscrypt/lib64/libjavacrypto.so
        7706b74000-7706ba0000 r-xp 0001c000 fe:1d 30                             /apex/com.android.conscrypt/lib64/libjavacrypto.so
        7706ba0000-7706ba2000 r--p 00048000 fe:1d 30                             /apex/com.android.conscrypt/lib64/libjavacrypto.so
        7706ba2000-7706ba4000 rw-p 00049000 fe:1d 30                             /apex/com.android.conscrypt/lib64/libjavacrypto.so
        7706ba4000-7706ba5000 rw-p 00000000 00:00 0                              [anon:.bss]
        7707111000-7707115000 r--p 00000000 fe:02 2833                           /system/lib64/libmiui_runtime.so
        7707115000-7707119000 r-xp 00004000 fe:02 2833                           /system/lib64/libmiui_runtime.so
        7707119000-770711a000 r--p 00008000 fe:02 2833                           /system/lib64/libmiui_runtime.so
        770711a000-770711b000 rw-p 00008000 fe:02 2833                           /system/lib64/libmiui_runtime.so
        770711b000-770711f000 rw-p 00000000 00:00 0                              [anon:.bss]
        770715d000-7707193000 r--p 00000000 fe:23 464800                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libQSec.so
        7707193000-77071f1000 r-xp 00035000 fe:23 464800                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libQSec.so
        77071f1000-77071f7000 r--p 00092000 fe:23 464800                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libQSec.so
        77071f7000-77071f8000 rw-p 00097000 fe:23 464800                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libQSec.so
        77071f8000-7707200000 rw-p 00000000 00:00 0                              [anon:.bss]
        7707224000-7707c0a000 ---p 00000000 00:00 0 
        7707c0a000-7707c0c000 rw-p 00000000 00:00 0 
        7707c0c000-7708224000 ---p 00000000 00:00 0 
        7708224000-7708225000 ---p 00000000 00:00 0 
        7708225000-7708226000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26635]
        7708226000-7708321000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26635]
        7708321000-7708322000 ---p 00000000 00:00 0 
        7708322000-7708324000 ---p 00000000 00:00 0 
        7708324000-7708326000 rw-p 00000000 00:00 0 
        7708326000-7709322000 ---p 00000000 00:00 0 
        7709322000-7709323000 ---p 00000000 00:00 0 
        7709323000-7709324000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26634]
        7709324000-770941f000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26634]
        770941f000-7709420000 ---p 00000000 00:00 0 
        7709420000-770951e000 r--p 00000000 00:20 4                              /dev/binderfs/binder
        770951e000-7709d9e000 ---p 00000000 00:00 0 
        7709d9e000-7709da0000 rw-p 00000000 00:00 0 
        7709da0000-770a51e000 ---p 00000000 00:00 0 
        770a51e000-770a51f000 ---p 00000000 00:00 0 
        770a51f000-770a520000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26633]
        770a520000-770a627000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26633]
        770a627000-770a628000 ---p 00000000 00:00 0 
        770a628000-770ad04000 ---p 00000000 00:00 0 
        770ad04000-770ad06000 rw-p 00000000 00:00 0 
        770ad06000-770c240000 ---p 00000000 00:00 0 
        770c240000-770c242000 rw-p 00000000 00:00 0 
        770c242000-770c628000 ---p 00000000 00:00 0 
        770c628000-770c629000 ---p 00000000 00:00 0 
        770c629000-770c62a000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26632]
        770c62a000-770c731000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26632]
        770c731000-770c733000 ---p 00000000 00:00 0 
        770c733000-770c734000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26631]
        770c734000-770c83b000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26631]
        770c83b000-770c83c000 ---p 00000000 00:00 0 
        770c83c000-770d7d2000 ---p 00000000 00:00 0 
        770d7d2000-770d7d4000 rw-p 00000000 00:00 0 
        770d7d4000-770d83c000 ---p 00000000 00:00 0 
        770d83c000-770d83d000 ---p 00000000 00:00 0 
        770d83d000-770d83e000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26630]
        770d83e000-770d945000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26630]
        770d945000-770d946000 ---p 00000000 00:00 0 
        770d946000-770e80c000 ---p 00000000 00:00 0 
        770e80c000-770e80e000 rw-p 00000000 00:00 0 
        770e80e000-770e946000 ---p 00000000 00:00 0 
        770e946000-770e947000 ---p 00000000 00:00 0 
        770e947000-770e948000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26629]
        770e948000-770ea43000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26629]
        770ea43000-770ea44000 ---p 00000000 00:00 0 
        770ea44000-770ea58000 r--p 00000000 fe:1c 109                            /apex/com.android.art/lib64/libperfetto_hprof.so
        770ea58000-770eac3000 r-xp 00014000 fe:1c 109                            /apex/com.android.art/lib64/libperfetto_hprof.so
        770eac3000-770eac6000 r--p 0007f000 fe:1c 109                            /apex/com.android.art/lib64/libperfetto_hprof.so
        770eac6000-770eac7000 rw-p 00081000 fe:1c 109                            /apex/com.android.art/lib64/libperfetto_hprof.so
        770eac7000-770eac9000 rw-p 00000000 00:00 0                              [anon:.bss]
        770eb27000-770eff0000 ---p 00000000 00:00 0 
        770eff0000-770eff2000 rw-p 00000000 00:00 0 
        770eff2000-7710058000 ---p 00000000 00:00 0 
        7710058000-771005a000 rw-p 00000000 00:00 0 
        771005a000-7710cc0000 ---p 00000000 00:00 0 
        7710cc0000-7710cc2000 rw-p 00000000 00:00 0 
        7710cc2000-7712598000 ---p 00000000 00:00 0 
        7712598000-771259a000 rw-p 00000000 00:00 0 
        771259a000-77132ce000 ---p 00000000 00:00 0 
        77132ce000-77132d0000 rw-p 00000000 00:00 0 
        77132d0000-7713b27000 ---p 00000000 00:00 0 
        7713b27000-7713b28000 ---p 00000000 00:00 0 
        7713b28000-7713b29000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26628]
        7713b29000-7713c24000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26628]
        7713c24000-7713c25000 ---p 00000000 00:00 0 
        7713c25000-7713c46000 r--p 00000000 fe:23 462610                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/oat/arm64/base.odex
        7713c46000-7714f90000 rw-p 00000000 fe:23 431855                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/oat/arm64/base.vdex
        7714f90000-7714f91000 r--p 00021000 fe:23 462610                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/oat/arm64/base.odex
        7714f91000-7714f92000 rw-p 00022000 fe:23 462610                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/oat/arm64/base.odex
        7715000000-7715400000 ---p 00000000 00:00 0 
        7715400000-7715800000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        7715800000-7716192000 ---p 00000000 00:00 0 
        7716192000-7716194000 rw-p 00000000 00:00 0 
        7716194000-7716800000 ---p 00000000 00:00 0 
        7716800000-771a800000 rw-s 00000000 00:01 12269169                       /memfd:jit-cache (deleted)
        771a800000-771a8d3000 r--p 00000000 fe:1c 82                             /apex/com.android.art/lib64/libart-compiler.so
        771a8d3000-771aa00000 ---p 00000000 00:00 0 
        771aa00000-771ad3a000 r-xp 00200000 fe:1c 82                             /apex/com.android.art/lib64/libart-compiler.so
        771ad3a000-771ae00000 ---p 00000000 00:00 0 
        771ae00000-771ae17000 r--p 00600000 fe:1c 82                             /apex/com.android.art/lib64/libart-compiler.so
        771ae17000-771b016000 ---p 00000000 00:00 0 
        771b016000-771b017000 rw-p 00616000 fe:1c 82                             /apex/com.android.art/lib64/libart-compiler.so
        771b017000-771b01f000 rw-p 00000000 00:00 0                              [anon:.bss]
        771b049000-771b05a000 r-xp 00000000 fe:23 103714                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libfekit.so
        771b05a000-771b05c000 r--p 00010000 fe:23 103714                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libfekit.so
        771b05c000-771b05d000 rw-p 00011000 fe:23 103714                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/lib/arm64/libfekit.so
        771b0fa000-771b0fb000 ---p 00000000 00:00 0 
        771b0fb000-771b0fc000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26623]
        771b0fc000-771b1ff000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26623]
        771b1ff000-771b200000 ---p 00000000 00:00 0 
        771b200000-771e400000 ---p 00000000 00:00 0 
        771e404000-771e41c000 r--p 00000000 fe:1c 106                            /apex/com.android.art/lib64/libopenjdk.so
        771e41c000-771e43b000 r-xp 00018000 fe:1c 106                            /apex/com.android.art/lib64/libopenjdk.so
        771e43b000-771e43c000 r--p 00037000 fe:1c 106                            /apex/com.android.art/lib64/libopenjdk.so
        771e43c000-771e43f000 rw-p 00037000 fe:1c 106                            /apex/com.android.art/lib64/libopenjdk.so
        771e45f000-771e4ba000 r--p 00000000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e4ba000-771e537000 r-xp 0005b000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e537000-771e594000 --xp 000d8000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e594000-771e599000 r-xp 00135000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e599000-771e5a9000 r--p 0013a000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e5a9000-771e5aa000 rw-p 00149000 fe:1c 93                             /apex/com.android.art/lib64/libcrypto.so
        771e5aa000-771e5b0000 rw-p 00000000 00:00 0                              [anon:.bss]
        771e600000-7721400000 ---p 00000000 00:00 0 
        7721451000-7721455000 r--p 00000000 fe:1c 107                            /apex/com.android.art/lib64/libopenjdkjvm.so
        7721455000-7721459000 r-xp 00004000 fe:1c 107                            /apex/com.android.art/lib64/libopenjdkjvm.so
        7721459000-772145a000 r--p 00008000 fe:1c 107                            /apex/com.android.art/lib64/libopenjdkjvm.so
        7721485000-772148c000 r--p 00000000 fe:1c 97                             /apex/com.android.art/lib64/libexpat.so
        772148c000-77214a8000 r-xp 00007000 fe:1c 97                             /apex/com.android.art/lib64/libexpat.so
        77214a8000-77214aa000 r--p 00023000 fe:1c 97                             /apex/com.android.art/lib64/libexpat.so
        77214c0000-77214d0000 r--p 00000000 fe:1c 98                             /apex/com.android.art/lib64/libjavacore.so
        77214d0000-77214fc000 r-xp 00010000 fe:1c 98                             /apex/com.android.art/lib64/libjavacore.so
        77214fc000-77214fd000 r--p 0003c000 fe:1c 98                             /apex/com.android.art/lib64/libjavacore.so
        77214fd000-7721500000 rw-p 0003c000 fe:1c 98                             /apex/com.android.art/lib64/libjavacore.so
        7721515000-7721516000 r--p 00000000 fe:1c 81                             /apex/com.android.art/lib64/libandroidio.so
        7721516000-7721517000 r-xp 00001000 fe:1c 81                             /apex/com.android.art/lib64/libandroidio.so
        7721517000-7721518000 r--p 00002000 fe:1c 81                             /apex/com.android.art/lib64/libandroidio.so
        7721518000-7721519000 rw-p 00002000 fe:1c 81                             /apex/com.android.art/lib64/libandroidio.so
        772155d000-7722ea6000 r--s 00000000 07:78 14                             /apex/com.android.i18n/etc/icu/icudt70l.dat
        7722ea6000-7722ead000 r--p 00000000 07:78 30                             /apex/com.android.i18n/lib64/libicu_jni.so
        7722ead000-7722eb8000 r-xp 00007000 07:78 30                             /apex/com.android.i18n/lib64/libicu_jni.so
        7722eb8000-7722eb9000 r--p 00012000 07:78 30                             /apex/com.android.i18n/lib64/libicu_jni.so
        7722eb9000-7722eba000 rw-p 00012000 07:78 30                             /apex/com.android.i18n/lib64/libicu_jni.so
        7722ec0000-7722ec2000 r--p 00000000 fe:02 3013                           /system/lib64/libwebviewchromium_plat_support.so
        7722ec2000-7722ec4000 r-xp 00002000 fe:02 3013                           /system/lib64/libwebviewchromium_plat_support.so
        7722ec4000-7722ec5000 r--p 00004000 fe:02 3013                           /system/lib64/libwebviewchromium_plat_support.so
        7722ec5000-7722ec6000 rw-p 00004000 fe:02 3013                           /system/lib64/libwebviewchromium_plat_support.so
        7722f0d000-7722f0e000 r--p 00000000 fe:02 2953                           /system/lib64/libstdc++.so
        7722f0e000-7722f10000 r-xp 00001000 fe:02 2953                           /system/lib64/libstdc++.so
        7722f10000-7722f11000 r--p 00003000 fe:02 2953                           /system/lib64/libstdc++.so
        7722f68000-7722f86000 r--p 00000000 fe:02 2458                           /system/lib64/android.hardware.renderscript@1.0.so
        7722f86000-7722faf000 r-xp 0001e000 fe:02 2458                           /system/lib64/android.hardware.renderscript@1.0.so
        7722faf000-7722fb3000 r--p 00047000 fe:02 2458                           /system/lib64/android.hardware.renderscript@1.0.so
        7722fb3000-7722fb4000 rw-p 0004a000 fe:02 2458                           /system/lib64/android.hardware.renderscript@1.0.so
        7722fd1000-7722fd8000 r--p 00000000 fe:02 2545                           /system/lib64/libRS.so
        7722fd8000-7722fe3000 r-xp 00007000 fe:02 2545                           /system/lib64/libRS.so
        7722fe3000-7722fe4000 r--p 00012000 fe:02 2545                           /system/lib64/libRS.so
        7722fe4000-7722fe5000 rw-p 00012000 fe:02 2545                           /system/lib64/libRS.so
        7722fe5000-7722fe6000 rw-p 00000000 00:00 0                              [anon:.bss]
        7723007000-7723009000 r--p 00000000 fe:02 2541                           /system/lib64/libOpenSLES.so
        7723009000-772300a000 r-xp 00002000 fe:02 2541                           /system/lib64/libOpenSLES.so
        772300a000-772300b000 r--p 00003000 fe:02 2541                           /system/lib64/libOpenSLES.so
        7723046000-7723048000 r--p 00000000 fe:02 2540                           /system/lib64/libOpenMAXAL.so
        7723048000-7723049000 r-xp 00002000 fe:02 2540                           /system/lib64/libOpenMAXAL.so
        7723049000-772304a000 r--p 00003000 fe:02 2540                           /system/lib64/libOpenMAXAL.so
        7723098000-772309b000 r--p 00000000 fe:02 2770                           /system/lib64/libjnigraphics.so
        772309b000-772309d000 r-xp 00003000 fe:02 2770                           /system/lib64/libjnigraphics.so
        772309d000-772309e000 r--p 00005000 fe:02 2770                           /system/lib64/libjnigraphics.so
        77230c8000-77230d7000 r--p 00000000 fe:02 2631                           /system/lib64/libcamera2ndk.so
        77230d7000-7723107000 r-xp 0000f000 fe:02 2631                           /system/lib64/libcamera2ndk.so
        7723107000-772310a000 r--p 0003f000 fe:02 2631                           /system/lib64/libcamera2ndk.so
        772310a000-772310b000 rw-p 00041000 fe:02 2631                           /system/lib64/libcamera2ndk.so
        772315c000-7723160000 r--p 00000000 fe:02 2565                           /system/lib64/libamidi.so
        7723160000-7723164000 r-xp 00004000 fe:02 2565                           /system/lib64/libamidi.so
        7723164000-7723165000 r--p 00008000 fe:02 2565                           /system/lib64/libamidi.so
        7723165000-7723166000 rw-p 00008000 fe:02 2565                           /system/lib64/libamidi.so
        7723194000-772319a000 r--p 00000000 fe:02 2304                           /system/lib64/aaudio-aidl-cpp.so
        772319a000-77231a3000 r-xp 00006000 fe:02 2304                           /system/lib64/aaudio-aidl-cpp.so
        77231a3000-77231a6000 r--p 0000f000 fe:02 2304                           /system/lib64/aaudio-aidl-cpp.so
        77231a6000-77231a7000 rw-p 00011000 fe:02 2304                           /system/lib64/aaudio-aidl-cpp.so
        77231d0000-77231d4000 r--p 00000000 fe:02 2557                           /system/lib64/libaaudio.so
        77231d4000-77231d8000 r-xp 00004000 fe:02 2557                           /system/lib64/libaaudio.so
        77231d8000-77231d9000 r--p 00008000 fe:02 2557                           /system/lib64/libaaudio.so
        7723209000-772322a000 r--p 00000000 fe:02 2558                           /system/lib64/libaaudio_internal.so
        772322a000-7723262000 r-xp 00021000 fe:02 2558                           /system/lib64/libaaudio_internal.so
        7723262000-7723269000 r--p 00059000 fe:02 2558                           /system/lib64/libaaudio_internal.so
        7723269000-772326a000 rw-p 0005f000 fe:02 2558                           /system/lib64/libaaudio_internal.so
        7723281000-77232cd000 r--p 00000000 fe:02 3021                           /system/lib64/libxml2.so
        77232cd000-77233b6000 r-xp 0004c000 fe:02 3021                           /system/lib64/libxml2.so
        77233b6000-77233b9000 r--p 00135000 fe:02 3021                           /system/lib64/libxml2.so
        77233b9000-77233bb000 rw-p 00137000 fe:02 3021                           /system/lib64/libxml2.so
        77233bb000-77233bc000 rw-p 00000000 00:00 0                              [anon:.bss]
        77233cc000-77233d7000 r--p 00000000 fe:02 2448                           /system/lib64/android.hardware.power@1.1.so
        77233d7000-77233df000 r-xp 0000b000 fe:02 2448                           /system/lib64/android.hardware.power@1.1.so
        77233df000-77233e1000 r--p 00013000 fe:02 2448                           /system/lib64/android.hardware.power@1.1.so
        77233e1000-77233e2000 rw-p 00014000 fe:02 2448                           /system/lib64/android.hardware.power@1.1.so
        7723409000-772340e000 r--p 00000000 fe:02 2560                           /system/lib64/libactivitymanager_aidl.so
        772340e000-7723411000 r-xp 00005000 fe:02 2560                           /system/lib64/libactivitymanager_aidl.so
        7723411000-7723413000 r--p 00008000 fe:02 2560                           /system/lib64/libactivitymanager_aidl.so
        7723413000-7723414000 rw-p 00009000 fe:02 2560                           /system/lib64/libactivitymanager_aidl.so
        772342e000-772344e000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        772344e000-7723460000 r--p 00000000 fe:02 2883                           /system/lib64/libpowermanager.so
        7723460000-7723476000 r-xp 00012000 fe:02 2883                           /system/lib64/libpowermanager.so
        7723476000-772347d000 r--p 00028000 fe:02 2883                           /system/lib64/libpowermanager.so
        772347d000-772347e000 rw-p 0002e000 fe:02 2883                           /system/lib64/libpowermanager.so
        7723486000-772349c000 r--p 00000000 fe:02 2566                           /system/lib64/libandroid.so
        772349c000-77234af000 r-xp 00016000 fe:02 2566                           /system/lib64/libandroid.so
        77234af000-77234b2000 r--p 00029000 fe:02 2566                           /system/lib64/libandroid.so
        77234b2000-77234b3000 rw-p 0002b000 fe:02 2566                           /system/lib64/libandroid.so
        77234c2000-77234c8000 r--p 00000000 fe:02 2443                           /system/lib64/android.hardware.power-V3-cpp.so
        77234c8000-77234cd000 r-xp 00006000 fe:02 2443                           /system/lib64/android.hardware.power-V3-cpp.so
        77234cd000-77234cf000 r--p 0000b000 fe:02 2443                           /system/lib64/android.hardware.power-V3-cpp.so
        77234cf000-77234d1000 rw-p 0000c000 fe:02 2443                           /system/lib64/android.hardware.power-V3-cpp.so
        77234ea000-772350a000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7723600000-7723c00000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        7723c08000-7723c68000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7723c68000-7723c72000 r--p 00000000 fe:02 2447                           /system/lib64/android.hardware.power@1.0.so
        7723c72000-7723c7a000 r-xp 0000a000 fe:02 2447                           /system/lib64/android.hardware.power@1.0.so
        7723c7a000-7723c7c000 r--p 00012000 fe:02 2447                           /system/lib64/android.hardware.power@1.0.so
        7723c7c000-7723c7d000 rw-p 00013000 fe:02 2447                           /system/lib64/android.hardware.power@1.0.so
        7723c88000-7723ca8000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7723d22000-7723d9b000 r--p 00000000 fe:10 28                             /apex/com.android.media/javalib/updatable-media.jar
        7723d9b000-772401b000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        772401b000-77240c2000 r--p 00000000 fe:08 19                             /apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar
        77241e1000-77242e1000 rw-p 00000000 00:00 0                              [anon:dalvik-non-moving-space inter region ref bitmap]
        77242e1000-77252e1000 rw-p 00000000 00:00 0                              [anon:dalvik-region-space inter region ref bitmap]
        77266e1000-7726ee2000 rw-p 00000000 00:00 0                              [anon:dalvik-live stack]
        7726ee2000-77276e3000 rw-p 00000000 00:00 0                              [anon:dalvik-allocation stack]
        77276e3000-7727ae4000 rw-p 00000000 00:00 0                              [anon:dalvik-card table]
        7727ae4000-7727be4000 rw-p 00000000 00:00 0                              [anon:dalvik-large object free list space allocation info map]
        7727be4000-7728be4000 rw-p 00000000 00:00 0                              [anon:dalvik-region space live bitmap]
        7728ce4000-7728de4000 rw-p 00000000 00:00 0                              [anon:dalvik-allocspace zygote / non moving space live-bitmap 0]
        7728de4000-7729098000 r--p 00004000 07:78 16                             /apex/com.android.i18n/javalib/core-icu4j.jar
        772c1b7000-772c2df000 r--p 00000000 fe:1c 37                             /apex/com.android.art/javalib/apache-xml.jar
        772c2df000-772c448000 r--p 00000000 fe:1c 38                             /apex/com.android.art/javalib/bouncycastle.jar
        772c448000-772c950000 r--p 00000000 fe:1c 40                             /apex/com.android.art/javalib/core-oj.jar
        772c950000-772c97f000 r--p 00000000 fe:1c 112                            /apex/com.android.art/lib64/libunwindstack.so
        772c97f000-772c9d7000 r-xp 0002f000 fe:1c 112                            /apex/com.android.art/lib64/libunwindstack.so
        772c9d7000-772c9dd000 r--p 00087000 fe:1c 112                            /apex/com.android.art/lib64/libunwindstack.so
        772c9dd000-772c9de000 rw-p 0008c000 fe:1c 112                            /apex/com.android.art/lib64/libunwindstack.so
        772c9e0000-772ca00000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        772ca00000-772fe00000 ---p 00000000 00:00 0 
        7730814000-7730818000 rw-p 00000000 00:00 0                              [anon:.bss]
        773081d000-773087d000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        773087d000-7730907000 r--p 00000000 fe:1c 39                             /apex/com.android.art/javalib/core-libart.jar
        7730907000-773090b000 r--p 00000000 fe:02 2573                           /system/lib64/libartpalette-system.so
        773090b000-773090f000 r-xp 00004000 fe:02 2573                           /system/lib64/libartpalette-system.so
        773090f000-7730910000 r--p 00008000 fe:02 2573                           /system/lib64/libartpalette-system.so
        7730910000-7730911000 rw-p 00008000 fe:02 2573                           /system/lib64/libartpalette-system.so
        7730917000-7730957000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7730957000-773095a000 r--p 00000000 fe:02 2968                           /system/lib64/libtombstoned_client.so
        773095a000-773095e000 r-xp 00003000 fe:02 2968                           /system/lib64/libtombstoned_client.so
        773095e000-773095f000 r--p 00007000 fe:02 2968                           /system/lib64/libtombstoned_client.so
        773096b000-773098b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        773098b000-77309a3000 r--p 00000000 fe:1c 94                             /apex/com.android.art/lib64/libdexfile.so
        77309a3000-77309d1000 r-xp 00018000 fe:1c 94                             /apex/com.android.art/lib64/libdexfile.so
        77309d1000-77309d3000 r--p 00046000 fe:1c 94                             /apex/com.android.art/lib64/libdexfile.so
        77309e0000-7730a00000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7730a00000-7734200000 ---p 00000000 00:00 0 
        7734200000-7734800000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        7734813000-7734853000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        7734853000-7734857000 r--p 00000000 fe:1c 100                            /apex/com.android.art/lib64/liblz4.so
        7734857000-773487a000 r-xp 00004000 fe:1c 100                            /apex/com.android.art/lib64/liblz4.so
        773487a000-773487b000 r--p 00027000 fe:1c 100                            /apex/com.android.art/lib64/liblz4.so
        7734895000-7734898000 ---p 00000000 00:00 0                              [anon:cfi shadow]
        7734898000-7734899000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734899000-7734b69000 ---p 00000000 00:00 0                              [anon:cfi shadow]
        7734b69000-7734b6a000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734b6a000-7734c4d000 ---p 00000000 00:00 0                              [anon:cfi shadow]
        7734c4d000-7734c4e000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734c4e000-7734c4f000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734c4f000-7734c52000 ---p 00000000 00:00 0                              [anon:cfi shadow]
        7734c52000-7734c53000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734c53000-7734c54000 r--p 00000000 00:00 0                              [anon:cfi shadow]
        7734c54000-77b4895000 ---p 00000000 00:00 0                              [anon:cfi shadow]
        77b4895000-77b489a000 r--p 00000000 fe:02 2911                           /system/lib64/libsf_cpupolicy.so
        77b489a000-77b48a1000 r-xp 00005000 fe:02 2911                           /system/lib64/libsf_cpupolicy.so
        77b48a1000-77b48a2000 r--p 0000c000 fe:02 2911                           /system/lib64/libsf_cpupolicy.so
        77b48a2000-77b48a3000 rw-p 0000c000 fe:02 2911                           /system/lib64/libsf_cpupolicy.so
        77b48a3000-77b48e3000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b490a000-77b4916000 r--p 00000000 fe:02 2812                           /system/lib64/libmediadrmmetrics_lite.so
        77b4916000-77b4925000 r-xp 0000c000 fe:02 2812                           /system/lib64/libmediadrmmetrics_lite.so
        77b4925000-77b4926000 r--p 0001b000 fe:02 2812                           /system/lib64/libmediadrmmetrics_lite.so
        77b4926000-77b4928000 rw-p 0001b000 fe:02 2812                           /system/lib64/libmediadrmmetrics_lite.so
        77b4928000-77b4948000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b4948000-77b494c000 r--p 00000000 fe:02 2941                           /system/lib64/libstagefright_codecbase.so
        77b494c000-77b4951000 r-xp 00004000 fe:02 2941                           /system/lib64/libstagefright_codecbase.so
        77b4951000-77b4952000 r--p 00009000 fe:02 2941                           /system/lib64/libstagefright_codecbase.so
        77b496f000-77b49af000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b49af000-77b49b0000 r--p 00000000 fe:02 2567                           /system/lib64/libandroid_net.so
        77b49b0000-77b49b1000 r-xp 00001000 fe:02 2567                           /system/lib64/libandroid_net.so
        77b49b1000-77b49b2000 r--p 00002000 fe:02 2567                           /system/lib64/libandroid_net.so
        77b49cf000-77b49d3000 r--p 00000000 fe:02 2518                           /system/lib64/capture_state_listener-aidl-cpp.so
        77b49d3000-77b49d6000 r-xp 00004000 fe:02 2518                           /system/lib64/capture_state_listener-aidl-cpp.so
        77b49d6000-77b49d8000 r--p 00007000 fe:02 2518                           /system/lib64/capture_state_listener-aidl-cpp.so
        77b49d8000-77b49d9000 rw-p 00008000 fe:02 2518                           /system/lib64/capture_state_listener-aidl-cpp.so
        77b49e0000-77b4a00000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b4a00000-77b4a12000 r--p 00000000 fe:02 2604                           /system/lib64/libbase.so
        77b4a12000-77b4a3e000 r-xp 00012000 fe:02 2604                           /system/lib64/libbase.so
        77b4a3e000-77b4a3f000 r--p 0003e000 fe:02 2604                           /system/lib64/libbase.so
        77b4a3f000-77b4a40000 rw-p 0003e000 fe:02 2604                           /system/lib64/libbase.so
        77b4a5a000-77b4adc000 r--p 00000000 fe:02 2731                           /system/lib64/libgui.so
        77b4adc000-77b4b86000 r-xp 00082000 fe:02 2731                           /system/lib64/libgui.so
        77b4b86000-77b4bab000 r--p 0012c000 fe:02 2731                           /system/lib64/libgui.so
        77b4bab000-77b4bad000 rw-p 00150000 fe:02 2731                           /system/lib64/libgui.so
        77b4bc0000-77b4c00000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b4c00000-77b6a00000 ---p 00000000 00:00 0 
        77b6a1b000-77b6a5b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6a5b000-77b6a63000 r--p 00000000 fe:02 3023                           /system/lib64/libz.so
        77b6a63000-77b6a76000 r-xp 00008000 fe:02 3023                           /system/lib64/libz.so
        77b6a76000-77b6a77000 r--p 0001b000 fe:02 3023                           /system/lib64/libz.so
        77b6a77000-77b6a78000 rw-p 0001b000 fe:02 3023                           /system/lib64/libz.so
        77b6a83000-77b6a8e000 r--p 00000000 fe:02 2415                           /system/lib64/android.hardware.graphics.mapper@2.0.so
        77b6a8e000-77b6a97000 r-xp 0000b000 fe:02 2415                           /system/lib64/android.hardware.graphics.mapper@2.0.so
        77b6a97000-77b6a99000 r--p 00014000 fe:02 2415                           /system/lib64/android.hardware.graphics.mapper@2.0.so
        77b6a99000-77b6a9a000 rw-p 00015000 fe:02 2415                           /system/lib64/android.hardware.graphics.mapper@2.0.so
        77b6ab7000-77b6ad7000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6ad7000-77b6ae0000 r--p 00000000 fe:02 2676                           /system/lib64/libdmabufheap.so
        77b6ae0000-77b6aeb000 r-xp 00009000 fe:02 2676                           /system/lib64/libdmabufheap.so
        77b6aeb000-77b6aec000 r--p 00014000 fe:02 2676                           /system/lib64/libdmabufheap.so
        77b6aec000-77b6aed000 rw-p 00014000 fe:02 2676                           /system/lib64/libdmabufheap.so
        77b6afc000-77b6b1c000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6b1c000-77b6b1e000 r--p 00000000 fe:02 2640                           /system/lib64/libcgrouprc.so
        77b6b1e000-77b6b1f000 r-xp 00002000 fe:02 2640                           /system/lib64/libcgrouprc.so
        77b6b1f000-77b6b20000 r--p 00003000 fe:02 2640                           /system/lib64/libcgrouprc.so
        77b6b20000-77b6b21000 rw-p 00003000 fe:02 2640                           /system/lib64/libcgrouprc.so
        77b6b35000-77b6b75000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6b75000-77b6b7a000 r--p 00000000 fe:02 2400                           /system/lib64/android.hardware.graphics.allocator-V1-ndk.so
        77b6b7a000-77b6b7d000 r-xp 00005000 fe:02 2400                           /system/lib64/android.hardware.graphics.allocator-V1-ndk.so
        77b6b7d000-77b6b7e000 r--p 00008000 fe:02 2400                           /system/lib64/android.hardware.graphics.allocator-V1-ndk.so
        77b6b7e000-77b6b7f000 rw-p 00008000 fe:02 2400                           /system/lib64/android.hardware.graphics.allocator-V1-ndk.so
        77b6b8b000-77b6b95000 r--p 00000000 fe:02 2488                           /system/lib64/android.hidl.token@1.0.so
        77b6b95000-77b6b9d000 r-xp 0000a000 fe:02 2488                           /system/lib64/android.hidl.token@1.0.so
        77b6b9d000-77b6b9f000 r--p 00012000 fe:02 2488                           /system/lib64/android.hidl.token@1.0.so
        77b6b9f000-77b6ba0000 rw-p 00013000 fe:02 2488                           /system/lib64/android.hidl.token@1.0.so
        77b6bb3000-77b6bd3000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6bd3000-77b6be0000 r--p 00000000 fe:02 2650                           /system/lib64/libcodec2_client.so
        77b6be0000-77b6bfc000 r-xp 0000d000 fe:02 2650                           /system/lib64/libcodec2_client.so
        77b6bfc000-77b6bfe000 r--p 00029000 fe:02 2650                           /system/lib64/libcodec2_client.so
        77b6bfe000-77b6bff000 rw-p 0002a000 fe:02 2650                           /system/lib64/libcodec2_client.so
        77b6c10000-77b6c30000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6c30000-77b6c33000 r--p 00000000 fe:02 2511                           /system/lib64/audiopolicy-types-aidl-cpp.so
        77b6c33000-77b6c38000 r-xp 00003000 fe:02 2511                           /system/lib64/audiopolicy-types-aidl-cpp.so
        77b6c38000-77b6c39000 r--p 00008000 fe:02 2511                           /system/lib64/audiopolicy-types-aidl-cpp.so
        77b6c4a000-77b6c6a000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6c6a000-77b6c6f000 r--p 00000000 fe:02 2668                           /system/lib64/libdataloader.so
        77b6c6f000-77b6c7a000 r-xp 00005000 fe:02 2668                           /system/lib64/libdataloader.so
        77b6c7a000-77b6c7b000 r--p 00010000 fe:02 2668                           /system/lib64/libdataloader.so
        77b6c7b000-77b6c7c000 rw-p 00010000 fe:02 2668                           /system/lib64/libdataloader.so
        77b6c95000-77b6cb5000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6cb5000-77b6cb6000 r--p 00000000 fe:02 2649                           /system/lib64/libcodec2.so
        77b6cb6000-77b6cb7000 r-xp 00001000 fe:02 2649                           /system/lib64/libcodec2.so
        77b6cb7000-77b6cb8000 r--p 00002000 fe:02 2649                           /system/lib64/libcodec2.so
        77b6cc2000-77b6ccd000 r--p 00000000 fe:02 2720                           /system/lib64/libgpud_sys.so
        77b6ccd000-77b6cdd000 r-xp 0000b000 fe:02 2720                           /system/lib64/libgpud_sys.so
        77b6cdd000-77b6cde000 r--p 0001b000 fe:02 2720                           /system/lib64/libgpud_sys.so
        77b6cde000-77b6cdf000 rw-p 0001b000 fe:02 2720                           /system/lib64/libgpud_sys.so
        77b6cdf000-77b6ce2000 rw-p 00000000 00:00 0                              [anon:.bss]
        77b6ce8000-77b6d28000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6d28000-77b6d2c000 r--p 00000000 fe:02 2508                           /system/lib64/audioclient-types-aidl-cpp.so
        77b6d2c000-77b6d34000 r-xp 00004000 fe:02 2508                           /system/lib64/audioclient-types-aidl-cpp.so
        77b6d34000-77b6d35000 r--p 0000c000 fe:02 2508                           /system/lib64/audioclient-types-aidl-cpp.so
        77b6d47000-77b6d90000 r--p 00000000 fe:02 2628                           /system/lib64/libc++.so
        77b6d90000-77b6dee000 r-xp 00049000 fe:02 2628                           /system/lib64/libc++.so
        77b6dee000-77b6df5000 r--p 000a7000 fe:02 2628                           /system/lib64/libc++.so
        77b6df5000-77b6df6000 rw-p 000ad000 fe:02 2628                           /system/lib64/libc++.so
        77b6df6000-77b6df9000 rw-p 00000000 00:00 0                              [anon:.bss]
        77b6e02000-77b6e33000 r--p 00000000 fe:02 2985                           /system/lib64/libvintf.so
        77b6e33000-77b6e8d000 r-xp 00031000 fe:02 2985                           /system/lib64/libvintf.so
        77b6e8d000-77b6e91000 r--p 0008b000 fe:02 2985                           /system/lib64/libvintf.so
        77b6e91000-77b6e92000 rw-p 0008e000 fe:02 2985                           /system/lib64/libvintf.so
        77b6ea2000-77b6ec2000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6ec2000-77b6ed0000 r--p 00000000 fe:02 2510                           /system/lib64/audiopolicy-aidl-cpp.so
        77b6ed0000-77b6f00000 r-xp 0000e000 fe:02 2510                           /system/lib64/audiopolicy-aidl-cpp.so
        77b6f00000-77b6f04000 r--p 0003e000 fe:02 2510                           /system/lib64/audiopolicy-aidl-cpp.so
        77b6f04000-77b6f05000 rw-p 00041000 fe:02 2510                           /system/lib64/audiopolicy-aidl-cpp.so
        77b6f16000-77b6f56000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b6f56000-77b6f7e000 r--p 00000000 fe:02 2760                           /system/lib64/libinput.so
        77b6f7e000-77b6fb6000 r-xp 00028000 fe:02 2760                           /system/lib64/libinput.so
        77b6fb6000-77b6fbc000 r--p 00060000 fe:02 2760                           /system/lib64/libinput.so
        77b6fbc000-77b6fbd000 rw-p 00065000 fe:02 2760                           /system/lib64/libinput.so
        77b6fdc000-77b6fdd000 r--p 00000000 fe:02 2944                           /system/lib64/libstagefright_http_support.so
        77b6fdd000-77b6fdf000 r-xp 00001000 fe:02 2944                           /system/lib64/libstagefright_http_support.so
        77b6fdf000-77b6fe0000 r--p 00003000 fe:02 2944                           /system/lib64/libstagefright_http_support.so
        77b6fe0000-77b7000000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77b7000000-77ba400000 ---p 00000000 00:00 0 
        77ba409000-77ba469000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba469000-77ba46f000 r--p 00000000 fe:02 2718                           /system/lib64/libged_sys.so
        77ba46f000-77ba477000 r-xp 00006000 fe:02 2718                           /system/lib64/libged_sys.so
        77ba477000-77ba478000 r--p 0000e000 fe:02 2718                           /system/lib64/libged_sys.so
        77ba478000-77ba479000 rw-p 0000e000 fe:02 2718                           /system/lib64/libged_sys.so
        77ba48e000-77ba496000 r--p 00000000 fe:02 3039                           /system/lib64/spatializer-aidl-cpp.so
        77ba496000-77ba4a2000 r-xp 00008000 fe:02 3039                           /system/lib64/spatializer-aidl-cpp.so
        77ba4a2000-77ba4a5000 r--p 00014000 fe:02 3039                           /system/lib64/spatializer-aidl-cpp.so
        77ba4a5000-77ba4a6000 rw-p 00016000 fe:02 3039                           /system/lib64/spatializer-aidl-cpp.so
        77ba4b2000-77ba4f2000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba4f2000-77ba4f4000 r--p 00000000 fe:02 2948                           /system/lib64/libstagefright_surface_utils.so
        77ba4f4000-77ba4f7000 r-xp 00002000 fe:02 2948                           /system/lib64/libstagefright_surface_utils.so
        77ba4f7000-77ba4f8000 r--p 00005000 fe:02 2948                           /system/lib64/libstagefright_surface_utils.so
        77ba501000-77ba532000 r--p 00000000 fe:02 2434                           /system/lib64/android.hardware.media.c2@1.0.so
        77ba532000-77ba575000 r-xp 00031000 fe:02 2434                           /system/lib64/android.hardware.media.c2@1.0.so
        77ba575000-77ba57f000 r--p 00074000 fe:02 2434                           /system/lib64/android.hardware.media.c2@1.0.so
        77ba57f000-77ba580000 rw-p 0007d000 fe:02 2434                           /system/lib64/android.hardware.media.c2@1.0.so
        77ba590000-77ba59a000 r--p 00000000 fe:02 2603                           /system/lib64/libbacktrace.so
        77ba59a000-77ba5b4000 r-xp 0000a000 fe:02 2603                           /system/lib64/libbacktrace.so
        77ba5b4000-77ba5b7000 r--p 00024000 fe:02 2603                           /system/lib64/libbacktrace.so
        77ba5b7000-77ba5b8000 rw-p 00026000 fe:02 2603                           /system/lib64/libbacktrace.so
        77ba5cc000-77ba5ec000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba5ec000-77ba5f0000 r--p 00000000 fe:02 2771                           /system/lib64/libjpeg-alpha-oal.so
        77ba5f0000-77ba5f2000 r-xp 00004000 fe:02 2771                           /system/lib64/libjpeg-alpha-oal.so
        77ba5f2000-77ba5f3000 r--p 00006000 fe:02 2771                           /system/lib64/libjpeg-alpha-oal.so
        77ba5f3000-77ba5f4000 rw-p 00006000 fe:02 2771                           /system/lib64/libjpeg-alpha-oal.so
        77ba60a000-77ba612000 r--p 00000000 fe:02 2651                           /system/lib64/libcodec2_hidl_client@1.0.so
        77ba612000-77ba623000 r-xp 00008000 fe:02 2651                           /system/lib64/libcodec2_hidl_client@1.0.so
        77ba623000-77ba624000 r--p 00019000 fe:02 2651                           /system/lib64/libcodec2_hidl_client@1.0.so
        77ba640000-77ba65a000 r--p 00000000 fe:02 2384                           /system/lib64/android.hardware.drm@1.1.so
        77ba65a000-77ba675000 r-xp 0001a000 fe:02 2384                           /system/lib64/android.hardware.drm@1.1.so
        77ba675000-77ba67a000 r--p 00035000 fe:02 2384                           /system/lib64/android.hardware.drm@1.1.so
        77ba67a000-77ba67b000 rw-p 00039000 fe:02 2384                           /system/lib64/android.hardware.drm@1.1.so
        77ba686000-77ba6a6000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba6a6000-77ba6ae000 r--p 00000000 fe:02 2726                           /system/lib64/libgralloctypes.so
        77ba6ae000-77ba6b9000 r-xp 00008000 fe:02 2726                           /system/lib64/libgralloctypes.so
        77ba6b9000-77ba6ba000 r--p 00013000 fe:02 2726                           /system/lib64/libgralloctypes.so
        77ba6ba000-77ba6bb000 rw-p 00013000 fe:02 2726                           /system/lib64/libgralloctypes.so
        77ba6ce000-77ba6d7000 r--p 00000000 fe:02 2752                           /system/lib64/libimg_utils.so
        77ba6d7000-77ba6e9000 r-xp 00009000 fe:02 2752                           /system/lib64/libimg_utils.so
        77ba6e9000-77ba6eb000 r--p 0001b000 fe:02 2752                           /system/lib64/libimg_utils.so
        77ba6eb000-77ba6ec000 rw-p 0001c000 fe:02 2752                           /system/lib64/libimg_utils.so
        77ba6ec000-77ba6ed000 rw-p 00000000 00:00 0                              [anon:.bss]
        77ba709000-77ba729000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba729000-77ba734000 r--p 00000000 fe:02 3050                           /system/lib64/vendor.mediatek.hardware.mms@1.2.so
        77ba734000-77ba73c000 r-xp 0000b000 fe:02 3050                           /system/lib64/vendor.mediatek.hardware.mms@1.2.so
        77ba73c000-77ba73e000 r--p 00013000 fe:02 3050                           /system/lib64/vendor.mediatek.hardware.mms@1.2.so
        77ba73e000-77ba73f000 rw-p 00014000 fe:02 3050                           /system/lib64/vendor.mediatek.hardware.mms@1.2.so
        77ba73f000-77ba75f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba75f000-77ba769000 r--p 00000000 fe:02 2611                           /system/lib64/libbinder_ndk.so
        77ba769000-77ba773000 r-xp 0000a000 fe:02 2611                           /system/lib64/libbinder_ndk.so
        77ba773000-77ba775000 r--p 00014000 fe:02 2611                           /system/lib64/libbinder_ndk.so
        77ba775000-77ba776000 rw-p 00015000 fe:02 2611                           /system/lib64/libbinder_ndk.so
        77ba795000-77ba7b7000 r--p 00000000 fe:02 2383                           /system/lib64/android.hardware.drm@1.0.so
        77ba7b7000-77ba7e6000 r-xp 00022000 fe:02 2383                           /system/lib64/android.hardware.drm@1.0.so
        77ba7e6000-77ba7ed000 r--p 00051000 fe:02 2383                           /system/lib64/android.hardware.drm@1.0.so
        77ba7ed000-77ba7ee000 rw-p 00057000 fe:02 2383                           /system/lib64/android.hardware.drm@1.0.so
        77ba809000-77ba813000 r--p 00000000 fe:02 2402                           /system/lib64/android.hardware.graphics.allocator@3.0.so
        77ba813000-77ba81b000 r-xp 0000a000 fe:02 2402                           /system/lib64/android.hardware.graphics.allocator@3.0.so
        77ba81b000-77ba81d000 r--p 00012000 fe:02 2402                           /system/lib64/android.hardware.graphics.allocator@3.0.so
        77ba81d000-77ba81e000 rw-p 00013000 fe:02 2402                           /system/lib64/android.hardware.graphics.allocator@3.0.so
        77ba837000-77ba857000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba857000-77ba87a000 r--p 00000000 fe:02 2809                           /system/lib64/libmediadrm.so
        77ba87a000-77ba8ad000 r-xp 00023000 fe:02 2809                           /system/lib64/libmediadrm.so
        77ba8ad000-77ba8b1000 r--p 00056000 fe:02 2809                           /system/lib64/libmediadrm.so
        77ba8b1000-77ba8b2000 rw-p 00059000 fe:02 2809                           /system/lib64/libmediadrm.so
        77ba8c3000-77ba8c7000 r--p 00000000 fe:02 2622                           /system/lib64/libbpf_minimal.so
        77ba8c7000-77ba8cf000 r-xp 00004000 fe:02 2622                           /system/lib64/libbpf_minimal.so
        77ba8cf000-77ba8d0000 r--p 0000c000 fe:02 2622                           /system/lib64/libbpf_minimal.so
        77ba8d0000-77ba8d1000 rw-p 0000c000 fe:02 2622                           /system/lib64/libbpf_minimal.so
        77ba8e4000-77ba924000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba924000-77ba927000 r--p 00000000 fe:02 2406                           /system/lib64/android.hardware.graphics.common-V3-ndk.so
        77ba927000-77ba92a000 r-xp 00003000 fe:02 2406                           /system/lib64/android.hardware.graphics.common-V3-ndk.so
        77ba92a000-77ba92b000 r--p 00006000 fe:02 2406                           /system/lib64/android.hardware.graphics.common-V3-ndk.so
        77ba92b000-77ba92c000 rw-p 00006000 fe:02 2406                           /system/lib64/android.hardware.graphics.common-V3-ndk.so
        77ba931000-77ba951000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba951000-77ba95b000 r--p 00000000 fe:02 2401                           /system/lib64/android.hardware.graphics.allocator@2.0.so
        77ba95b000-77ba963000 r-xp 0000a000 fe:02 2401                           /system/lib64/android.hardware.graphics.allocator@2.0.so
        77ba963000-77ba965000 r--p 00012000 fe:02 2401                           /system/lib64/android.hardware.graphics.allocator@2.0.so
        77ba965000-77ba966000 rw-p 00013000 fe:02 2401                           /system/lib64/android.hardware.graphics.allocator@2.0.so
        77ba96e000-77ba98e000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba98e000-77ba997000 r--p 00000000 fe:02 2440                           /system/lib64/android.hardware.memtrack@1.0.so
        77ba997000-77ba99e000 r-xp 00009000 fe:02 2440                           /system/lib64/android.hardware.memtrack@1.0.so
        77ba99e000-77ba9a0000 r--p 00010000 fe:02 2440                           /system/lib64/android.hardware.memtrack@1.0.so
        77ba9a0000-77ba9a1000 rw-p 00011000 fe:02 2440                           /system/lib64/android.hardware.memtrack@1.0.so
        77ba9b6000-77ba9f6000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77ba9f6000-77ba9f7000 r--p 00000000 fe:02 2920                           /system/lib64/libshmemutil.so
        77ba9f7000-77ba9f9000 r-xp 00001000 fe:02 2920                           /system/lib64/libshmemutil.so
        77ba9f9000-77ba9fa000 r--p 00003000 fe:02 2920                           /system/lib64/libshmemutil.so
        77baa0c000-77babc9000 r--p 00000000 fe:02 2870                           /system/lib64/libpdfium.so
        77babc9000-77bade4000 r-xp 001bd000 fe:02 2870                           /system/lib64/libpdfium.so
        77bade4000-77badf2000 r--p 003d8000 fe:02 2870                           /system/lib64/libpdfium.so
        77badf2000-77badf5000 rw-p 003e5000 fe:02 2870                           /system/lib64/libpdfium.so
        77badf5000-77badfd000 rw-p 00000000 00:00 0                              [anon:.bss]
        77bae00000-77bd200000 ---p 00000000 00:00 0 
        77bd21e000-77bd21f000 r--p 00000000 fe:02 3037                           /system/lib64/shared-file-region-aidl-cpp.so
        77bd21f000-77bd221000 r-xp 00001000 fe:02 3037                           /system/lib64/shared-file-region-aidl-cpp.so
        77bd221000-77bd222000 r--p 00003000 fe:02 3037                           /system/lib64/shared-file-region-aidl-cpp.so
        77bd241000-77bd248000 r--p 00000000 fe:02 2904                           /system/lib64/libselinux.so
        77bd248000-77bd25b000 r-xp 00007000 fe:02 2904                           /system/lib64/libselinux.so
        77bd25b000-77bd25c000 r--p 0001a000 fe:02 2904                           /system/lib64/libselinux.so
        77bd25c000-77bd25d000 rw-p 0001a000 fe:02 2904                           /system/lib64/libselinux.so
        77bd25d000-77bd25f000 rw-p 00000000 00:00 0                              [anon:.bss]
        77bd277000-77bd297000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd297000-77bd298000 r--p 00000000 fe:02 2653                           /system/lib64/libcodec2_hidl_client@1.2.so
        77bd298000-77bd29a000 r-xp 00001000 fe:02 2653                           /system/lib64/libcodec2_hidl_client@1.2.so
        77bd29a000-77bd29b000 r--p 00003000 fe:02 2653                           /system/lib64/libcodec2_hidl_client@1.2.so
        77bd2a2000-77bd2c2000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd2c2000-77bd2ec000 r--p 00000000 fe:02 2712                           /system/lib64/libft2.so
        77bd2ec000-77bd362000 r-xp 0002a000 fe:02 2712                           /system/lib64/libft2.so
        77bd362000-77bd367000 r--p 000a0000 fe:02 2712                           /system/lib64/libft2.so
        77bd376000-77bd396000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd396000-77bd39a000 r--p 00000000 fe:02 2739                           /system/lib64/libheif.so
        77bd39a000-77bd39f000 r-xp 00004000 fe:02 2739                           /system/lib64/libheif.so
        77bd39f000-77bd3a0000 r--p 00009000 fe:02 2739                           /system/lib64/libheif.so
        77bd3a0000-77bd3db000 r--s 00000000 07:70 14                             /apex/com.android.tzdata/etc/icu/icu_tzdata.dat
        77bd3db000-77bd3dd000 r--p 00000000 fe:02 2806                           /system/lib64/libmedia_jni_utils.so
        77bd3dd000-77bd3df000 r-xp 00002000 fe:02 2806                           /system/lib64/libmedia_jni_utils.so
        77bd3df000-77bd3e0000 r--p 00004000 fe:02 2806                           /system/lib64/libmedia_jni_utils.so
        77bd3fa000-77bd41a000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd41a000-77bd42d000 r--p 00000000 fe:02 2535                           /system/lib64/libGLESv3.so
        77bd42d000-77bd434000 r-xp 00013000 fe:02 2535                           /system/lib64/libGLESv3.so
        77bd434000-77bd435000 r--p 0001a000 fe:02 2535                           /system/lib64/libGLESv3.so
        77bd44a000-77bd45a000 r--p 00000000 fe:02 2943                           /system/lib64/libstagefright_framecapture_utils.so
        77bd45a000-77bd477000 r-xp 00010000 fe:02 2943                           /system/lib64/libstagefright_framecapture_utils.so
        77bd477000-77bd479000 r--p 0002d000 fe:02 2943                           /system/lib64/libstagefright_framecapture_utils.so
        77bd479000-77bd47a000 rw-p 0002e000 fe:02 2943                           /system/lib64/libstagefright_framecapture_utils.so
        77bd489000-77bd48a000 r--p 00000000 fe:02 2955                           /system/lib64/libsync.so
        77bd48a000-77bd48b000 r-xp 00001000 fe:02 2955                           /system/lib64/libsync.so
        77bd48b000-77bd48c000 r--p 00002000 fe:02 2955                           /system/lib64/libsync.so
        77bd48c000-77bd48d000 rw-p 00002000 fe:02 2955                           /system/lib64/libsync.so
        77bd499000-77bd4f9000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd4f9000-77bd4fa000 r--p 00000000 fe:02 2818                           /system/lib64/libmediandk_utils.so
        77bd4fa000-77bd4fc000 r-xp 00001000 fe:02 2818                           /system/lib64/libmediandk_utils.so
        77bd4fc000-77bd4fd000 r--p 00003000 fe:02 2818                           /system/lib64/libmediandk_utils.so
        77bd51c000-77bd53c000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd53c000-77bd53d000 r--p 00000000 fe:02 2733                           /system/lib64/libhardware.so
        77bd53d000-77bd53e000 r-xp 00001000 fe:02 2733                           /system/lib64/libhardware.so
        77bd53e000-77bd53f000 r--p 00002000 fe:02 2733                           /system/lib64/libhardware.so
        77bd54c000-77bd56c000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd56c000-77bd571000 r--p 00000000 07:78 26                             /apex/com.android.i18n/lib64/libandroidicu.so
        77bd571000-77bd572000 r-xp 00005000 07:78 26                             /apex/com.android.i18n/lib64/libandroidicu.so
        77bd572000-77bd573000 r--p 00006000 07:78 26                             /apex/com.android.i18n/lib64/libandroidicu.so
        77bd585000-77bd5a5000 r--s 00000000 00:10 80                             /dev/__properties__/u:object_r:binder_cache_system_server_prop:s0
        77bd5a5000-77bd5af000 r--p 00000000 fe:02 2551                           /system/lib64/libSurfaceFlingerProp.so
        77bd5af000-77bd5b8000 r-xp 0000a000 fe:02 2551                           /system/lib64/libSurfaceFlingerProp.so
        77bd5b8000-77bd5b9000 r--p 00013000 fe:02 2551                           /system/lib64/libSurfaceFlingerProp.so
        77bd5b9000-77bd5ba000 rw-p 00013000 fe:02 2551                           /system/lib64/libSurfaceFlingerProp.so
        77bd5c6000-77bd5d7000 r--p 00000000 fe:02 2807                           /system/lib64/libmedia_omx.so
        77bd5d7000-77bd5ee000 r-xp 00011000 fe:02 2807                           /system/lib64/libmedia_omx.so
        77bd5ee000-77bd5f5000 r--p 00028000 fe:02 2807                           /system/lib64/libmedia_omx.so
        77bd5f5000-77bd5f6000 rw-p 0002e000 fe:02 2807                           /system/lib64/libmedia_omx.so
        77bd5ff000-77bd63f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd63f000-77bd67e000 r--p 00000000 fe:02 2735                           /system/lib64/libharfbuzz_ng.so
        77bd67e000-77bd78d000 r-xp 0003f000 fe:02 2735                           /system/lib64/libharfbuzz_ng.so
        77bd78d000-77bd78e000 r--p 0014e000 fe:02 2735                           /system/lib64/libharfbuzz_ng.so
        77bd78e000-77bd790000 rw-p 0014e000 fe:02 2735                           /system/lib64/libharfbuzz_ng.so
        77bd7a0000-77bd800000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bd800000-77be200000 ---p 00000000 00:00 0 
        77be20c000-77be24c000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be24c000-77be25c000 r--p 00000000 fe:02 2878                           /system/lib64/libpng.so
        77be25c000-77be291000 r-xp 00010000 fe:02 2878                           /system/lib64/libpng.so
        77be291000-77be292000 r--p 00045000 fe:02 2878                           /system/lib64/libpng.so
        77be294000-77be2f4000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be2f4000-77be2f6000 r--p 00000000 fe:1c 111                            /apex/com.android.art/lib64/libsigchain.so
        77be2f6000-77be2fa000 r-xp 00002000 fe:1c 111                            /apex/com.android.art/lib64/libsigchain.so
        77be2fa000-77be2fb000 r--p 00006000 fe:1c 111                            /apex/com.android.art/lib64/libsigchain.so
        77be2fb000-77be2fc000 rw-p 00006000 fe:1c 111                            /apex/com.android.art/lib64/libsigchain.so
        77be2fc000-77be2fd000 rw-p 00000000 00:00 0                              [anon:.bss]
        77be316000-77be322000 r--p 00000000 fe:1c 104                            /apex/com.android.art/lib64/libnativeloader.so
        77be322000-77be33a000 r-xp 0000c000 fe:1c 104                            /apex/com.android.art/lib64/libnativeloader.so
        77be33a000-77be33b000 r--p 00024000 fe:1c 104                            /apex/com.android.art/lib64/libnativeloader.so
        77be33b000-77be33c000 rw-p 00024000 fe:1c 104                            /apex/com.android.art/lib64/libnativeloader.so
        77be33c000-77be33d000 rw-p 00000000 00:00 0                              [anon:.bss]
        77be34b000-77be36b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be36b000-77be370000 r--p 00000000 fe:02 2815                           /system/lib64/libmediametrics.so
        77be370000-77be37b000 r-xp 00005000 fe:02 2815                           /system/lib64/libmediametrics.so
        77be37b000-77be37c000 r--p 00010000 fe:02 2815                           /system/lib64/libmediametrics.so
        77be37c000-77be37d000 rw-p 00010000 fe:02 2815                           /system/lib64/libmediametrics.so
        77be382000-77be39a000 r--p 00000000 fe:02 3017                           /system/lib64/libwilhelm.so
        77be39a000-77be3bd000 r-xp 00018000 fe:02 3017                           /system/lib64/libwilhelm.so
        77be3bd000-77be3c2000 r--p 0003b000 fe:02 3017                           /system/lib64/libwilhelm.so
        77be3c2000-77be3c3000 rw-p 0003f000 fe:02 3017                           /system/lib64/libwilhelm.so
        77be436000-77be47f000 r--p 00000000 fe:02 2628                           /system/lib64/libc++.so
        77be47f000-77be4dd000 r-xp 00049000 fe:02 2628                           /system/lib64/libc++.so
        77be4dd000-77be4e4000 r--p 000a7000 fe:02 2628                           /system/lib64/libc++.so
        77be4e4000-77be4e5000 rw-p 000ad000 fe:02 2628                           /system/lib64/libc++.so
        77be4e5000-77be4e8000 rw-p 00000000 00:00 0                              [anon:.bss]
        77be4e9000-77be549000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be549000-77be55d000 r--p 00000000 fe:02 2817                           /system/lib64/libmediandk.so
        77be55d000-77be57c000 r-xp 00014000 fe:02 2817                           /system/lib64/libmediandk.so
        77be57c000-77be57e000 r--p 00033000 fe:02 2817                           /system/lib64/libmediandk.so
        77be57e000-77be57f000 rw-p 00034000 fe:02 2817                           /system/lib64/libmediandk.so
        77be599000-77be5b9000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be5b9000-77be5ba000 r--p 00000000 fe:02 2353                           /system/lib64/android.hardware.camera.common@1.0.so
        77be5ba000-77be5bb000 r-xp 00001000 fe:02 2353                           /system/lib64/android.hardware.camera.common@1.0.so
        77be5bb000-77be5bc000 r--p 00002000 fe:02 2353                           /system/lib64/android.hardware.camera.common@1.0.so
        77be5d3000-77be5f3000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77be5f3000-77be5f9000 r--p 00000000 fe:02 2533                           /system/lib64/libGLESv1_CM.so
        77be5f9000-77be5fc000 r-xp 00006000 fe:02 2533                           /system/lib64/libGLESv1_CM.so
        77be5fc000-77be5fd000 r--p 00009000 fe:02 2533                           /system/lib64/libGLESv1_CM.so
        77be600000-77bfe00000 ---p 00000000 00:00 0 
        77bfe05000-77bfe45000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bfe45000-77bfe46000 r--p 00000000 fe:02 2846                           /system/lib64/libnativebridge_lazy.so
        77bfe46000-77bfe47000 r-xp 00001000 fe:02 2846                           /system/lib64/libnativebridge_lazy.so
        77bfe47000-77bfe48000 r--p 00002000 fe:02 2846                           /system/lib64/libnativebridge_lazy.so
        77bfe48000-77bfe49000 rw-p 00002000 fe:02 2846                           /system/lib64/libnativebridge_lazy.so
        77bfe62000-77bfe82000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bfe82000-77bfe97000 r--p 00000000 fe:02 2404                           /system/lib64/android.hardware.graphics.bufferqueue@1.0.so
        77bfe97000-77bfeae000 r-xp 00015000 fe:02 2404                           /system/lib64/android.hardware.graphics.bufferqueue@1.0.so
        77bfeae000-77bfeb2000 r--p 0002c000 fe:02 2404                           /system/lib64/android.hardware.graphics.bufferqueue@1.0.so
        77bfeb2000-77bfeb3000 rw-p 0002f000 fe:02 2404                           /system/lib64/android.hardware.graphics.bufferqueue@1.0.so
        77bfeb6000-77bfed6000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bfed6000-77bfeec000 r--p 00000000 fe:02 2915                           /system/lib64/libsfplugin_ccodec_utils.so
        77bfeec000-77bff2e000 r-xp 00016000 fe:02 2915                           /system/lib64/libsfplugin_ccodec_utils.so
        77bff2e000-77bff30000 r--p 00058000 fe:02 2915                           /system/lib64/libsfplugin_ccodec_utils.so
        77bff30000-77bff31000 rw-p 00059000 fe:02 2915                           /system/lib64/libsfplugin_ccodec_utils.so
        77bff31000-77bff32000 rw-p 00000000 00:0").append("0 0                              [anon:.bss]
        77bff40000-77bff54000 r--p 00000000 fe:02 2579                           /system/lib64/libaudioclient_aidl_conversion.so
        77bff54000-77bff7d000 r-xp 00014000 fe:02 2579                           /system/lib64/libaudioclient_aidl_conversion.so
        77bff7d000-77bff7f000 r--p 0003d000 fe:02 2579                           /system/lib64/libaudioclient_aidl_conversion.so
        77bff7f000-77bff80000 rw-p 0003e000 fe:02 2579                           /system/lib64/libaudioclient_aidl_conversion.so
        77bff99000-77bff9e000 r--p 00000000 fe:02 2439                           /system/lib64/android.hardware.memtrack-V1-ndk.so
        77bff9e000-77bffa1000 r-xp 00005000 fe:02 2439                           /system/lib64/android.hardware.memtrack-V1-ndk.so
        77bffa1000-77bffa2000 r--p 00008000 fe:02 2439                           /system/lib64/android.hardware.memtrack-V1-ndk.so
        77bffa2000-77bffa3000 rw-p 00008000 fe:02 2439                           /system/lib64/android.hardware.memtrack-V1-ndk.so
        77bffa8000-77bffe8000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77bffe8000-77bffee000 r--p 00000000 fe:02 2626                           /system/lib64/libbufferhub.so
        77bffee000-77bfff6000 r-xp 00006000 fe:02 2626                           /system/lib64/libbufferhub.so
        77bfff6000-77bfff7000 r--p 0000e000 fe:02 2626                           /system/lib64/libbufferhub.so
        77bfff7000-77bfff8000 rw-p 0000e000 fe:02 2626                           /system/lib64/libbufferhub.so
        77c0000000-77c0136000 r--p 00000000 fe:02 2748                           /system/lib64/libhwui.so
        77c0136000-77c0200000 ---p 00000000 00:00 0 
        77c0200000-77c076c000 r-xp 00200000 fe:02 2748                           /system/lib64/libhwui.so
        77c076c000-77c0800000 ---p 00000000 00:00 0 
        77c0800000-77c0829000 r--p 00800000 fe:02 2748                           /system/lib64/libhwui.so
        77c0829000-77c0a28000 ---p 00000000 00:00 0 
        77c0a28000-77c0a33000 rw-p 00828000 fe:02 2748                           /system/lib64/libhwui.so
        77c0a33000-77c0a39000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c0a51000-77c0a91000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c0a91000-77c0a96000 r--p 00000000 fe:02 2635                           /system/lib64/libcamera_metadata.so
        77c0a96000-77c0a9c000 r-xp 00005000 fe:02 2635                           /system/lib64/libcamera_metadata.so
        77c0a9c000-77c0a9d000 r--p 0000b000 fe:02 2635                           /system/lib64/libcamera_metadata.so
        77c0a9d000-77c0a9f000 rw-p 0000b000 fe:02 2635                           /system/lib64/libcamera_metadata.so
        77c0aa4000-77c0ae4000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c0ae4000-77c0b11000 r--p 00000000 fe:02 2633                           /system/lib64/libcamera_client.so
        77c0b11000-77c0b5d000 r-xp 0002d000 fe:02 2633                           /system/lib64/libcamera_client.so
        77c0b5d000-77c0b6a000 r--p 00079000 fe:02 2633                           /system/lib64/libcamera_client.so
        77c0b6a000-77c0b6b000 rw-p 00085000 fe:02 2633                           /system/lib64/libcamera_client.so
        77c0b6b000-77c0b6c000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c0b7f000-77c0b9f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c0b9f000-77c0ba8000 r--p 00000000 fe:02 2967                           /system/lib64/libtinyxml2.so
        77c0ba8000-77c0bba000 r-xp 00009000 fe:02 2967                           /system/lib64/libtinyxml2.so
        77c0bba000-77c0bbb000 r--p 0001b000 fe:02 2967                           /system/lib64/libtinyxml2.so
        77c0bbb000-77c0bbc000 rw-p 0001b000 fe:02 2967                           /system/lib64/libtinyxml2.so
        77c0bc7000-77c0bc8000 r--p 00000000 fe:02 2377                           /system/lib64/android.hardware.configstore-utils.so
        77c0bc8000-77c0bc9000 r-xp 00001000 fe:02 2377                           /system/lib64/android.hardware.configstore-utils.so
        77c0bc9000-77c0bca000 r--p 00002000 fe:02 2377                           /system/lib64/android.hardware.configstore-utils.so
        77c0be0000-77c0c00000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c0c00000-77c1a00000 ---p 00000000 00:00 0 
        77c1a1d000-77c1a5d000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c1a5d000-77c1a7c000 r--p 00000000 fe:02 2886                           /system/lib64/libprocessgroup.so
        77c1a7c000-77c1ab1000 r-xp 0001f000 fe:02 2886                           /system/lib64/libprocessgroup.so
        77c1ab1000-77c1ab3000 r--p 00054000 fe:02 2886                           /system/lib64/libprocessgroup.so
        77c1ab3000-77c1ab4000 rw-p 00055000 fe:02 2886                           /system/lib64/libprocessgroup.so
        77c1abe000-77c1ade000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c1ade000-77c1ae0000 r--p 00000000 fe:02 2512                           /system/lib64/av-types-aidl-cpp.so
        77c1ae0000-77c1ae2000 r-xp 00002000 fe:02 2512                           /system/lib64/av-types-aidl-cpp.so
        77c1ae2000-77c1ae3000 r--p 00004000 fe:02 2512                           /system/lib64/av-types-aidl-cpp.so
        77c1ae3000-77c1b03000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c1b03000-77c1b17000 r--p 00000000 fe:02 2410                           /system/lib64/android.hardware.graphics.composer3-V1-ndk.so
        77c1b17000-77c1b30000 r-xp 00014000 fe:02 2410                           /system/lib64/android.hardware.graphics.composer3-V1-ndk.so
        77c1b30000-77c1b32000 r--p 0002d000 fe:02 2410                           /system/lib64/android.hardware.graphics.composer3-V1-ndk.so
        77c1b32000-77c1b33000 rw-p 0002e000 fe:02 2410                           /system/lib64/android.hardware.graphics.composer3-V1-ndk.so
        77c1b4c000-77c1b51000 r--p 00000000 fe:02 2502                           /system/lib64/android.system.suspend-V1-ndk.so
        77c1b51000-77c1b55000 r-xp 00005000 fe:02 2502                           /system/lib64/android.system.suspend-V1-ndk.so
        77c1b55000-77c1b56000 r--p 00009000 fe:02 2502                           /system/lib64/android.system.suspend-V1-ndk.so
        77c1b56000-77c1b57000 rw-p 00009000 fe:02 2502                           /system/lib64/android.system.suspend-V1-ndk.so
        77c1b58000-77c1b98000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c1b98000-77c1ba6000 r--p 00000000 fe:02 2418                           /system/lib64/android.hardware.graphics.mapper@4.0.so
        77c1ba6000-77c1bb3000 r-xp 0000e000 fe:02 2418                           /system/lib64/android.hardware.graphics.mapper@4.0.so
        77c1bb3000-77c1bb5000 r--p 0001b000 fe:02 2418                           /system/lib64/android.hardware.graphics.mapper@4.0.so
        77c1bb5000-77c1bb6000 rw-p 0001c000 fe:02 2418                           /system/lib64/android.hardware.graphics.mapper@4.0.so
        77c1bc0000-77c1bd0000 r--p 00000000 fe:02 2583                           /system/lib64/libaudiofoundation.so
        77c1bd0000-77c1bfb000 r-xp 00010000 fe:02 2583                           /system/lib64/libaudiofoundation.so
        77c1bfb000-77c1bfd000 r--p 0003b000 fe:02 2583                           /system/lib64/libaudiofoundation.so
        77c1bfd000-77c1bfe000 rw-p 0003c000 fe:02 2583                           /system/lib64/libaudiofoundation.so
        77c1c16000-77c1cc6000 r--p 00000000 07:78 32                             /apex/com.android.i18n/lib64/libicuuc.so
        77c1cc6000-77c1de3000 r-xp 000b0000 07:78 32                             /apex/com.android.i18n/lib64/libicuuc.so
        77c1de3000-77c1df8000 r--p 001cd000 07:78 32                             /apex/com.android.i18n/lib64/libicuuc.so
        77c1df8000-77c1df9000 rw-p 001e1000 07:78 32                             /apex/com.android.i18n/lib64/libicuuc.so
        77c1df9000-77c1dfb000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c1e00000-77c4200000 ---p 00000000 00:00 0 
        77c4202000-77c4262000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4262000-77c426a000 r--p 00000000 fe:02 3032                           /system/lib64/packagemanager_aidl-cpp.so
        77c426a000-77c4271000 r-xp 00008000 fe:02 3032                           /system/lib64/packagemanager_aidl-cpp.so
        77c4271000-77c4274000 r--p 0000f000 fe:02 3032                           /system/lib64/packagemanager_aidl-cpp.so
        77c4274000-77c4275000 rw-p 00011000 fe:02 3032                           /system/lib64/packagemanager_aidl-cpp.so
        77c427b000-77c429b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c429b000-77c429d000 r--p 00000000 fe:02 2947                           /system/lib64/libstagefright_omx_utils.so
        77c429d000-77c429f000 r-xp 00002000 fe:02 2947                           /system/lib64/libstagefright_omx_utils.so
        77c429f000-77c42a0000 r--p 00004000 fe:02 2947                           /system/lib64/libstagefright_omx_utils.so
        77c42a0000-77c42a1000 rw-p 00004000 fe:02 2947                           /system/lib64/libstagefright_omx_utils.so
        77c42ab000-77c42eb000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c42eb000-77c42f1000 r--p 00000000 fe:02 2742                           /system/lib64/libhidl-gen-utils.so
        77c42f1000-77c42f8000 r-xp 00006000 fe:02 2742                           /system/lib64/libhidl-gen-utils.so
        77c42f8000-77c42f9000 r--p 0000d000 fe:02 2742                           /system/lib64/libhidl-gen-utils.so
        77c4313000-77c4320000 r--p 00000000 fe:02 2485                           /system/lib64/android.hidl.memory@1.0.so
        77c4320000-77c432d000 r-xp 0000d000 fe:02 2485                           /system/lib64/android.hidl.memory@1.0.so
        77c432d000-77c4330000 r--p 0001a000 fe:02 2485                           /system/lib64/android.hidl.memory@1.0.so
        77c4330000-77c4331000 rw-p 0001c000 fe:02 2485                           /system/lib64/android.hidl.memory@1.0.so
        77c4331000-77c4351000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4351000-77c435d000 r--p 00000000 fe:02 3051                           /system/lib64/vendor.mediatek.hardware.mms@1.3.so
        77c435d000-77c4366000 r-xp 0000c000 fe:02 3051                           /system/lib64/vendor.mediatek.hardware.mms@1.3.so
        77c4366000-77c4369000 r--p 00015000 fe:02 3051                           /system/lib64/vendor.mediatek.hardware.mms@1.3.so
        77c4369000-77c436a000 rw-p 00017000 fe:02 3051                           /system/lib64/vendor.mediatek.hardware.mms@1.3.so
        77c4375000-77c4395000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4395000-77c43bb000 r--p 00000000 fe:02 2437                           /system/lib64/android.hardware.media.omx@1.0.so
        77c43bb000-77c43ec000 r-xp 00026000 fe:02 2437                           /system/lib64/android.hardware.media.omx@1.0.so
        77c43ec000-77c43f4000 r--p 00057000 fe:02 2437                           /system/lib64/android.hardware.media.omx@1.0.so
        77c43f4000-77c43f5000 rw-p 0005e000 fe:02 2437                           /system/lib64/android.hardware.media.omx@1.0.so
        77c43ff000-77c441f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c441f000-77c4420000 r--p 00000000 07:68 39                             /apex/com.android.runtime/lib64/bionic/libdl.so
        77c4420000-77c4421000 rwxp 00001000 07:68 39                             /apex/com.android.runtime/lib64/bionic/libdl.so
        77c4421000-77c4422000 r--p 00002000 07:68 39                             /apex/com.android.runtime/lib64/bionic/libdl.so
        77c4422000-77c4423000 ---p 00000000 00:00 0 
        77c4423000-77c4424000 r--p 00000000 00:00 0                              [anon:.bss]
        77c4441000-77c4470000 r--p 00000000 fe:02 2976                           /system/lib64/libunwindstack.so
        77c4470000-77c44c8000 r-xp 0002f000 fe:02 2976                           /system/lib64/libunwindstack.so
        77c44c8000-77c44ce000 r--p 00087000 fe:02 2976                           /system/lib64/libunwindstack.so
        77c44ce000-77c44cf000 rw-p 0008c000 fe:02 2976                           /system/lib64/libunwindstack.so
        77c44e8000-77c4508000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4508000-77c450d000 r--p 00000000 fe:02 2792                           /system/lib64/liblog.so
        77c450d000-77c4516000 r-xp 00005000 fe:02 2792                           /system/lib64/liblog.so
        77c4516000-77c4517000 r--p 0000e000 fe:02 2792                           /system/lib64/liblog.so
        77c4517000-77c4518000 rw-p 0000e000 fe:02 2792                           /system/lib64/liblog.so
        77c4537000-77c4567000 r--s 0027e000 fe:02 192                            /system/app/miuix/miuix.apk
        77c4567000-77c4568000 r--p 00000000 fe:02 2766                           /system/lib64/libion.so
        77c4568000-77c456a000 r-xp 00001000 fe:02 2766                           /system/lib64/libion.so
        77c456a000-77c456b000 r--p 00003000 fe:02 2766                           /system/lib64/libion.so
        77c456b000-77c456c000 rw-p 00003000 fe:02 2766                           /system/lib64/libion.so
        77c4581000-77c45a1000 r--s 00000000 00:10 293                            /dev/__properties__/u:object_r:system_mtk_amslog_prop:s0
        77c45a1000-77c45a3000 r--p 00000000 fe:1c 102                            /apex/com.android.art/lib64/libnativebridge.so
        77c45a3000-77c45a5000 r-xp 00002000 fe:1c 102                            /apex/com.android.art/lib64/libnativebridge.so
        77c45a5000-77c45a6000 r--p 00004000 fe:1c 102                            /apex/com.android.art/lib64/libnativebridge.so
        77c45a6000-77c45a7000 rw-p 00004000 fe:1c 102                            /apex/com.android.art/lib64/libnativebridge.so
        77c45c9000-77c45d3000 r--p 00000000 fe:02 2827                           /system/lib64/libmemunreachable.so
        77c45d3000-77c45f6000 r-xp 0000a000 fe:02 2827                           /system/lib64/libmemunreachable.so
        77c45f6000-77c45f9000 r--p 0002d000 fe:02 2827                           /system/lib64/libmemunreachable.so
        77c45f9000-77c45fa000 rw-p 0002f000 fe:02 2827                           /system/lib64/libmemunreachable.so
        77c45fa000-77c4622000 r--s 00120000 fe:02 190                            /system/app/mediatek-res/mediatek-res.apk
        77c4622000-77c4623000 r--p 00000000 07:68 40                             /apex/com.android.runtime/lib64/bionic/libdl_android.so
        77c4623000-77c4624000 r-xp 00001000 07:68 40                             /apex/com.android.runtime/lib64/bionic/libdl_android.so
        77c4624000-77c4625000 r--p 00002000 07:68 40                             /apex/com.android.runtime/lib64/bionic/libdl_android.so
        77c4626000-77c4666000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4666000-77c4667000 r--p 00000000 fe:02 2407                           /system/lib64/android.hardware.graphics.common@1.0.so
        77c4667000-77c4668000 r-xp 00001000 fe:02 2407                           /system/lib64/android.hardware.graphics.common@1.0.so
        77c4668000-77c4669000 r--p 00002000 fe:02 2407                           /system/lib64/android.hardware.graphics.common@1.0.so
        77c4678000-77c4698000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4698000-77c46d9000 r--p 00000000 fe:02 2744                           /system/lib64/libhidlbase.so
        77c46d9000-77c4732000 r-xp 00041000 fe:02 2744                           /system/lib64/libhidlbase.so
        77c4732000-77c473d000 r--p 0009a000 fe:02 2744                           /system/lib64/libhidlbase.so
        77c473d000-77c473e000 rw-p 000a4000 fe:02 2744                           /system/lib64/libhidlbase.so
        77c4741000-77c4756000 r--p 00000000 fe:02 2942                           /system/lib64/libstagefright_foundation.so
        77c4756000-77c4777000 r-xp 00015000 fe:02 2942                           /system/lib64/libstagefright_foundation.so
        77c4777000-77c4779000 r--p 00036000 fe:02 2942                           /system/lib64/libstagefright_foundation.so
        77c4779000-77c477a000 rw-p 00037000 fe:02 2942                           /system/lib64/libstagefright_foundation.so
        77c4783000-77c478e000 r--p 00000000 fe:02 3048                           /system/lib64/vendor.mediatek.hardware.mms@1.0.so
        77c478e000-77c4797000 r-xp 0000b000 fe:02 3048                           /system/lib64/vendor.mediatek.hardware.mms@1.0.so
        77c4797000-77c4799000 r--p 00014000 fe:02 3048                           /system/lib64/vendor.mediatek.hardware.mms@1.0.so
        77c4799000-77c479a000 rw-p 00015000 fe:02 3048                           /system/lib64/vendor.mediatek.hardware.mms@1.0.so
        77c47a4000-77c47c4000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c47c4000-77c47cf000 r--p 00000000 fe:02 2417                           /system/lib64/android.hardware.graphics.mapper@3.0.so
        77c47cf000-77c47d9000 r-xp 0000b000 fe:02 2417                           /system/lib64/android.hardware.graphics.mapper@3.0.so
        77c47d9000-77c47db000 r--p 00015000 fe:02 2417                           /system/lib64/android.hardware.graphics.mapper@3.0.so
        77c47db000-77c47dc000 rw-p 00016000 fe:02 2417                           /system/lib64/android.hardware.graphics.mapper@3.0.so
        77c47e8000-77c4808000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4808000-77c4815000 r--p 00000000 fe:02 2773                           /system/lib64/libjpeg.so
        77c4815000-77c4877000 r-xp 0000d000 fe:02 2773                           /system/lib64/libjpeg.so
        77c4877000-77c4878000 r--p 0006f000 fe:02 2773                           /system/lib64/libjpeg.so
        77c4878000-77c4879000 rw-p 0006f000 fe:02 2773                           /system/lib64/libjpeg.so
        77c488d000-77c48a9000 r--p 00000000 fe:02 2821                           /system/lib64/libmediautils.so
        77c48a9000-77c48e3000 r-xp 0001c000 fe:02 2821                           /system/lib64/libmediautils.so
        77c48e3000-77c48e9000 r--p 00056000 fe:02 2821                           /system/lib64/libmediautils.so
        77c48e9000-77c48ea000 rw-p 0005b000 fe:02 2821                           /system/lib64/libmediautils.so
        77c48ea000-77c48eb000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c4905000-77c4907000 r--p 00000000 fe:02 2591                           /system/lib64/libaudiomanager.so
        77c4907000-77c4909000 r-xp 00002000 fe:02 2591                           /system/lib64/libaudiomanager.so
        77c4909000-77c490a000 r--p 00004000 fe:02 2591                           /system/lib64/libaudiomanager.so
        77c490a000-77c490b000 rw-p 00004000 fe:02 2591                           /system/lib64/libaudiomanager.so
        77c4922000-77c4962000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4962000-77c4969000 r--p 00000000 fe:02 2669                           /system/lib64/libdatasource.so
        77c4969000-77c4974000 r-xp 00007000 fe:02 2669                           /system/lib64/libdatasource.so
        77c4974000-77c4976000 r--p 00012000 fe:02 2669                           /system/lib64/libdatasource.so
        77c4976000-77c4977000 rw-p 00013000 fe:02 2669                           /system/lib64/libdatasource.so
        77c4991000-77c49b1000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c49b1000-77c49b2000 r--p 00000000 fe:02 2408                           /system/lib64/android.hardware.graphics.common@1.1.so
        77c49b2000-77c49b3000 r-xp 00001000 fe:02 2408                           /system/lib64/android.hardware.graphics.common@1.1.so
        77c49b3000-77c49b4000 r--p 00002000 fe:02 2408                           /system/lib64/android.hardware.graphics.common@1.1.so
        77c49c0000-77c49d6000 r--p 00000000 fe:02 2852                           /system/lib64/libnblog.so
        77c49d6000-77c49fa000 r-xp 00016000 fe:02 2852                           /system/lib64/libnblog.so
        77c49fa000-77c49fc000 r--p 0003a000 fe:02 2852                           /system/lib64/libnblog.so
        77c49fc000-77c49fd000 rw-p 0003b000 fe:02 2852                           /system/lib64/libnblog.so
        77c4a02000-77c4a22000 r--s 00000000 00:10 281                            /dev/__properties__/u:object_r:surfaceflinger_prop:s0
        77c4a22000-77c4ae0000 r--p 00000000 fe:02 2568                           /system/lib64/libandroid_runtime.so
        77c4ae0000-77c4c34000 r-xp 000be000 fe:02 2568                           /system/lib64/libandroid_runtime.so
        77c4c34000-77c4c52000 r--p 00212000 fe:02 2568                           /system/lib64/libandroid_runtime.so
        77c4c52000-77c4c54000 rw-p 0022f000 fe:02 2568                           /system/lib64/libandroid_runtime.so
        77c4c54000-77c4c56000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c4c5c000-77c4cce000 r--p 00000000 fe:1d 21                             /apex/com.android.conscrypt/javalib/conscrypt.jar
        77c4cce000-77c4cd4000 r--p 00000000 fe:02 2877                           /system/lib64/libpiex.so
        77c4cd4000-77c4ce7000 r-xp 00006000 fe:02 2877                           /system/lib64/libpiex.so
        77c4ce7000-77c4ce8000 r--p 00019000 fe:02 2877                           /system/lib64/libpiex.so
        77c4ce8000-77c4ce9000 rw-p 00019000 fe:02 2877                           /system/lib64/libpiex.so
        77c4ce9000-77c4d09000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c4d09000-77c4d13000 r--p 00000000 fe:02 3049                           /system/lib64/vendor.mediatek.hardware.mms@1.1.so
        77c4d13000-77c4d1b000 r-xp 0000a000 fe:02 3049                           /system/lib64/vendor.mediatek.hardware.mms@1.1.so
        77c4d1b000-77c4d1d000 r--p 00012000 fe:02 3049                           /system/lib64/vendor.mediatek.hardware.mms@1.1.so
        77c4d1d000-77c4d1e000 rw-p 00013000 fe:02 3049                           /system/lib64/vendor.mediatek.hardware.mms@1.1.so
        77c4d23000-77c4d43000 r--s 00000000 00:10 109                            /dev/__properties__/u:object_r:config_prop:s0
        77c4d43000-77c4d54000 r--p 00000000 fe:02 2386                           /system/lib64/android.hardware.drm@1.3.so
        77c4d54000-77c4d61000 r-xp 00011000 fe:02 2386                           /system/lib64/android.hardware.drm@1.3.so
        77c4d61000-77c4d65000 r--p 0001e000 fe:02 2386                           /system/lib64/android.hardware.drm@1.3.so
        77c4d65000-77c4d66000 rw-p 00021000 fe:02 2386                           /system/lib64/android.hardware.drm@1.3.so
        77c4d6f000-77c4d8f000 r--s 00000000 00:10 193                            /dev/__properties__/u:object_r:hdmi_config_prop:s0
        77c4d8f000-77c4d9a000 r--p 00000000 fe:02 2373                           /system/lib64/android.hardware.cas.native@1.0.so
        77c4d9a000-77c4da2000 r-xp 0000b000 fe:02 2373                           /system/lib64/android.hardware.cas.native@1.0.so
        77c4da2000-77c4da4000 r--p 00013000 fe:02 2373                           /system/lib64/android.hardware.cas.native@1.0.so
        77c4da4000-77c4da5000 rw-p 00014000 fe:02 2373                           /system/lib64/android.hardware.cas.native@1.0.so
        77c4dc0000-77c4dd2000 r--p 00000000 fe:1c 91                             /apex/com.android.art/lib64/libbase.so
        77c4dd2000-77c4dfe000 r-xp 00012000 fe:1c 91                             /apex/com.android.art/lib64/libbase.so
        77c4dfe000-77c4dff000 r--p 0003e000 fe:1c 91                             /apex/com.android.art/lib64/libbase.so
        77c4dff000-77c4e00000 rw-p 0003e000 fe:1c 91                             /apex/com.android.art/lib64/libbase.so
        77c4e00000-77c8a00000 ---p 00000000 00:00 0 
        77c8a15000-77c8a35000 r--s 00000000 00:10 242                            /dev/__properties__/u:object_r:packagemanager_config_prop:s0
        77c8a35000-77c8a55000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8a55000-77c8a57000 r--p 00000000 fe:02 2825                           /system/lib64/libmemtrack.so
        77c8a57000-77c8a59000 r-xp 00002000 fe:02 2825                           /system/lib64/libmemtrack.so
        77c8a59000-77c8a5a000 r--p 00004000 fe:02 2825                           /system/lib64/libmemtrack.so
        77c8a5a000-77c8a5b000 rw-p 00004000 fe:02 2825                           /system/lib64/libmemtrack.so
        77c8a67000-77c8a87000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8a87000-77c8a9a000 r--p 00000000 fe:02 2405                           /system/lib64/android.hardware.graphics.bufferqueue@2.0.so
        77c8a9a000-77c8aae000 r-xp 00013000 fe:02 2405                           /system/lib64/android.hardware.graphics.bufferqueue@2.0.so
        77c8aae000-77c8ab2000 r--p 00027000 fe:02 2405                           /system/lib64/android.hardware.graphics.bufferqueue@2.0.so
        77c8ab2000-77c8ab3000 rw-p 0002a000 fe:02 2405                           /system/lib64/android.hardware.graphics.bufferqueue@2.0.so
        77c8acc000-77c8aec000 r--s 00000000 00:10 646                            /dev/__properties__/u:object_r:vndk_prop:s0
        77c8aec000-77c8aed000 r--p 00000000 fe:02 2536                           /system/lib64/libJpegOal.so
        77c8aed000-77c8aee000 r-xp 00001000 fe:02 2536                           /system/lib64/libJpegOal.so
        77c8aee000-77c8aef000 r--p 00002000 fe:02 2536                           /system/lib64/libJpegOal.so
        77c8aef000-77c8af0000 rw-p 00002000 fe:02 2536                           /system/lib64/libJpegOal.so
        77c8aff000-77c8b1f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8b1f000-77c8b3c000 r--p 00000000 fe:02 2946                           /system/lib64/libstagefright_omx.so
        77c8b3c000-77c8b66000 r-xp 0001d000 fe:02 2946                           /system/lib64/libstagefright_omx.so
        77c8b66000-77c8b6c000 r--p 00047000 fe:02 2946                           /system/lib64/libstagefright_omx.so
        77c8b6c000-77c8b6d000 rw-p 0004c000 fe:02 2946                           /system/lib64/libstagefright_omx.so
        77c8b6d000-77c8bad000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8bad000-77c8bb3000 r--p 00000000 fe:02 2727                           /system/lib64/libgraphicsenv.so
        77c8bb3000-77c8bb7000 r-xp 00006000 fe:02 2727                           /system/lib64/libgraphicsenv.so
        77c8bb7000-77c8bb9000 r--p 0000a000 fe:02 2727                           /system/lib64/libgraphicsenv.so
        77c8bb9000-77c8bba000 rw-p 0000b000 fe:02 2727                           /system/lib64/libgraphicsenv.so
        77c8bc3000-77c8be3000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8be3000-77c8be7000 r--p 00000000 fe:02 3027                           /system/lib64/mediametricsservice-aidl-cpp.so
        77c8be7000-77c8bea000 r-xp 00004000 fe:02 3027                           /system/lib64/mediametricsservice-aidl-cpp.so
        77c8bea000-77c8bec000 r--p 00007000 fe:02 3027                           /system/lib64/mediametricsservice-aidl-cpp.so
        77c8bec000-77c8bed000 rw-p 00008000 fe:02 3027                           /system/lib64/mediametricsservice-aidl-cpp.so
        77c8c02000-77c8c4b000 r--p 00000000 fe:1c 92                             /apex/com.android.art/lib64/libc++.so
        77c8c4b000-77c8ca9000 r-xp 00049000 fe:1c 92                             /apex/com.android.art/lib64/libc++.so
        77c8ca9000-77c8cb0000 r--p 000a7000 fe:1c 92                             /apex/com.android.art/lib64/libc++.so
        77c8cb0000-77c8cb1000 rw-p 000ad000 fe:1c 92                             /apex/com.android.art/lib64/libc++.so
        77c8cb1000-77c8cb4000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c8cbf000-77c8cdf000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8cdf000-77c8d11000 r--p 00000000 fe:02 2802                           /system/lib64/libmedia.so
        77c8d11000-77c8d6a000 r-xp 00032000 fe:02 2802                           /system/lib64/libmedia.so
        77c8d6a000-77c8d7d000 r--p 0008b000 fe:02 2802                           /system/lib64/libmedia.so
        77c8d7d000-77c8d7e000 rw-p 0009d000 fe:02 2802                           /system/lib64/libmedia.so
        77c8d87000-77c8da7000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8da7000-77c8dcd000 r--p 00000000 fe:02 2387                           /system/lib64/android.hardware.drm@1.4.so
        77c8dcd000-77c8dee000 r-xp 00026000 fe:02 2387                           /system/lib64/android.hardware.drm@1.4.so
        77c8dee000-77c8df6000 r--p 00047000 fe:02 2387                           /system/lib64/android.hardware.drm@1.4.so
        77c8df6000-77c8df7000 rw-p 0004e000 fe:02 2387                           /system/lib64/android.hardware.drm@1.4.so
        77c8e12000-77c8e49000 r--p 00000000 fe:02 2571                           /system/lib64/libandroidfw.so
        77c8e49000-77c8e97000 r-xp 00037000 fe:02 2571                           /system/lib64/libandroidfw.so
        77c8e97000-77c8e9a000 r--p 00085000 fe:02 2571                           /system/lib64/libandroidfw.so
        77c8e9a000-77c8e9b000 rw-p 00087000 fe:02 2571                           /system/lib64/libandroidfw.so
        77c8ead000-77c8ecd000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c8ecd000-77c8fbb000 r--p 00000000 07:78 31                             /apex/com.android.i18n/lib64/libicui18n.so
        77c8fbb000-77c9169000 r-xp 000ee000 07:78 31                             /apex/com.android.i18n/lib64/libicui18n.so
        77c9169000-77c917d000 r--p 0029c000 07:78 31                             /apex/com.android.i18n/lib64/libicui18n.so
        77c917d000-77c917e000 rw-p 002af000 07:78 31                             /apex/com.android.i18n/lib64/libicui18n.so
        77c917e000-77c917f000 rw-p 00000000 00:00 0                              [anon:.bss]
        77c9180000-77c91a0000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77c91a0000-77c91c0000 r--s 00000000 00:10 97                             /dev/__properties__/u:object_r:build_odm_prop:s0
        77c91c0000-77c91d2000 r--p 00000000 07:68 41                             /apex/com.android.runtime/lib64/bionic/libm.so
        77c91d2000-77c91f8000 r-xp 00012000 07:68 41                             /apex/com.android.runtime/lib64/bionic/libm.so
        77c91f8000-77c91f9000 r--p 00038000 07:68 41                             /apex/com.android.runtime/lib64/bionic/libm.so
        77c91f9000-77c91fa000 rw-p 00038000 07:68 41                             /apex/com.android.runtime/lib64/bionic/libm.so
        77c9200000-77cbc00000 ---p 00000000 00:00 0 
        77cbc1b000-77cbc5b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cbc5b000-77cbc63000 r--p 00000000 fe:02 2876                           /system/lib64/libpermission.so
        77cbc63000-77cbc69000 r-xp 00008000 fe:02 2876                           /system/lib64/libpermission.so
        77cbc69000-77cbc6c000 r--p 0000e000 fe:02 2876                           /system/lib64/libpermission.so
        77cbc6c000-77cbc6d000 rw-p 00010000 fe:02 2876                           /system/lib64/libpermission.so
        77cbc79000-77cbc99000 r--s 00000000 00:10 196                            /dev/__properties__/u:object_r:hw_timeout_multiplier_prop:s0
        77cbc99000-77cbcb9000 r--s 00000000 00:10 175                            /dev/__properties__/u:object_r:exported_default_prop:s0
        77cbcb9000-77cbcba000 r--p 00000000 fe:02 2866                           /system/lib64/libpackagelistparser.so
        77cbcba000-77cbcbb000 r-xp 00001000 fe:02 2866                           /system/lib64/libpackagelistparser.so
        77cbcbb000-77cbcbc000 r--p 00002000 fe:02 2866                           /system/lib64/libpackagelistparser.so
        77cbccc000-77cbcd5000 r--p 00000000 fe:02 2667                           /system/lib64/libcutils.so
        77cbcd5000-77cbce0000 r-xp 00009000 fe:02 2667                           /system/lib64/libcutils.so
        77cbce0000-77cbce2000 r--p 00014000 fe:02 2667                           /system/lib64/libcutils.so
        77cbce2000-77cbce3000 rw-p 00015000 fe:02 2667                           /system/lib64/libcutils.so
        77cbcef000-77cbd0f000 r--s 00000000 00:10 259                            /dev/__properties__/u:object_r:radio_prop:s0
        77cbd0f000-77cbd14000 r--p 00000000 fe:02 2621                           /system/lib64/libbpf_bcc.so
        77cbd14000-77cbd18000 r-xp 00005000 fe:02 2621                           /system/lib64/libbpf_bcc.so
        77cbd18000-77cbd1a000 r--p 00009000 fe:02 2621                           /system/lib64/libbpf_bcc.so
        77cbd1a000-77cbd1b000 rw-p 0000a000 fe:02 2621                           /system/lib64/libbpf_bcc.so
        77cbd1e000-77cbd39000 r--s 01000000 fe:23 463181                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/base.apk
        77cbd39000-77cbd59000 r--s 00000000 00:10 90                             /dev/__properties__/u:object_r:bootloader_prop:s0
        77cbd59000-77cbd79000 r--s 00000000 00:10 274                            /dev/__properties__/u:object_r:soc_prop:s0
        77cbd79000-77cbd7a000 r--p 00000000 fe:02 2409                           /system/lib64/android.hardware.graphics.common@1.2.so
        77cbd7a000-77cbd7b000 r-xp 00001000 fe:02 2409                           /system/lib64/android.hardware.graphics.common@1.2.so
        77cbd7b000-77cbd7c000 r--p 00002000 fe:02 2409                           /system/lib64/android.hardware.graphics.common@1.2.so
        77cbd86000-77cbd8c000 r--p 00000000 fe:02 2522                           /system/lib64/effect-aidl-cpp.so
        77cbd8c000-77cbd92000 r-xp 00006000 fe:02 2522                           /system/lib64/effect-aidl-cpp.so
        77cbd92000-77cbd94000 r--p 0000c000 fe:02 2522                           /system/lib64/effect-aidl-cpp.so
        77cbd94000-77cbd95000 rw-p 0000d000 fe:02 2522                           /system/lib64/effect-aidl-cpp.so
        77cbda9000-77cbdc9000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cbdc9000-77cbdd2000 r--p 00000000 fe:02 2484                           /system/lib64/android.hidl.memory.token@1.0.so
        77cbdd2000-77cbdd9000 r-xp 00009000 fe:02 2484                           /system/lib64/android.hidl.memory.token@1.0.so
        77cbdd9000-77cbddb000 r--p 00010000 fe:02 2484                           /system/lib64/android.hidl.memory.token@1.0.so
        77cbddb000-77cbddc000 rw-p 00011000 fe:02 2484                           /system/lib64/android.hidl.memory.token@1.0.so
        77cbde8000-77cbe08000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cbe08000-77cbe17000 r--p 00000000 fe:02 2757                           /system/lib64/libincfs.so
        77cbe17000-77cbe33000 r-xp 0000f000 fe:02 2757                           /system/lib64/libincfs.so
        77cbe33000-77cbe34000 r--p 0002b000 fe:02 2757                           /system/lib64/libincfs.so
        77cbe34000-77cbe35000 rw-p 0002b000 fe:02 2757                           /system/lib64/libincfs.so
        77cbe53000-77cbe5a000 r--p 00000000 fe:02 2693                           /system/lib64/libexpat.so
        77cbe5a000-77cbe76000 r-xp 00007000 fe:02 2693                           /system/lib64/libexpat.so
        77cbe76000-77cbe78000 r--p 00023000 fe:02 2693                           /system/lib64/libexpat.so
        77cbe8c000-77cbe97000 r--p 00000000 fe:02 2416                           /system/lib64/android.hardware.graphics.mapper@2.1.so
        77cbe97000-77cbea0000 r-xp 0000b000 fe:02 2416                           /system/lib64/android.hardware.graphics.mapper@2.1.so
        77cbea0000-77cbea2000 r--p 00014000 fe:02 2416                           /system/lib64/android.hardware.graphics.mapper@2.1.so
        77cbea2000-77cbea3000 rw-p 00015000 fe:02 2416                           /system/lib64/android.hardware.graphics.mapper@2.1.so
        77cbea5000-77cbec5000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cbec5000-77cbec8000 r--p 00000000 fe:02 2980                           /system/lib64/libutilscallstack.so
        77cbec8000-77cbeca000 r-xp 00003000 fe:02 2980                           /system/lib64/libutilscallstack.so
        77cbeca000-77cbecb000 r--p 00005000 fe:02 2980                           /system/lib64/libutilscallstack.so
        77cbf35000-77cbf46000 r--p 00000000 fe:02 2509                           /system/lib64/audioflinger-aidl-cpp.so
        77cbf46000-77cbf72000 r-xp 00011000 fe:02 2509                           /system/lib64/audioflinger-aidl-cpp.so
        77cbf72000-77cbf78000 r--p 0003d000 fe:02 2509                           /system/lib64/audioflinger-aidl-cpp.so
        77cbf78000-77cbf79000 rw-p 00042000 fe:02 2509                           /system/lib64/audioflinger-aidl-cpp.so
        77cbf7b000-77cbf9b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cbf9b000-77cbfc2000 r--p 00000000 fe:02 2869                           /system/lib64/libpcre2.so
        77cbfc2000-77cbff4000 r-xp 00027000 fe:02 2869                           /system/lib64/libpcre2.so
        77cbff4000-77cbff5000 r--p 00059000 fe:02 2869                           /system/lib64/libpcre2.so
        77cbff5000-77cbff6000 rw-p 00059000 fe:02 2869                           /system/lib64/libpcre2.so
        77cc004000-77cc024000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cc024000-77cc06b000 r--p 00000000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc06b000-77cc0a9000 r-xp 00047000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0a9000-77cc0aa000 rwxp 00085000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0aa000-77cc0ac000 r-xp 00086000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0ac000-77cc0ad000 rwxp 00088000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0ad000-77cc0b0000 r-xp 00089000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b0000-77cc0b1000 rwxp 0008c000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b1000-77cc0b2000 r-xp 0008d000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b2000-77cc0b3000 rwxp 0008e000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b3000-77cc0b4000 r-xp 0008f000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b4000-77cc0b5000 rwxp 00090000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0b5000-77cc0be000 r-xp 00091000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0be000-77cc0bf000 rwxp 0009a000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0bf000-77cc0c3000 r-xp 0009b000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0c3000-77cc0c5000 rwxp 0009f000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc0c5000-77cc109000 r-xp 000a1000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc109000-77cc10b000 rwxp 000e5000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc10b000-77cc117000 r-xp 000e7000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc117000-77cc118000 rwxp 000f3000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc118000-77cc12b000 r-xp 000f4000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc12b000-77cc132000 r--p 00107000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc132000-77cc135000 rw-p 0010d000 07:68 38                             /apex/com.android.runtime/lib64/bionic/libc.so
        77cc135000-77cc345000 rw-p 00000000 00:00 0                              [anon:.bss]
        77cc345000-77cc346000 r--p 00000000 00:00 0                              [anon:.bss]
        77cc346000-77cc34e000 rw-p 00000000 00:00 0                              [anon:.bss]
        77cc3c8000-77cc3d0000 r--p 00000000 fe:02 2798                           /system/lib64/liblzma.so
        77cc3d0000-77cc3f3000 r-xp 00008000 fe:02 2798                           /system/lib64/liblzma.so
        77cc3f3000-77cc3f4000 r--p 0002b000 fe:02 2798                           /system/lib64/liblzma.so
        77cc3f4000-77cc3f5000 rw-p 0002b000 fe:02 2798                           /system/lib64/liblzma.so
        77cc3f5000-77cc3fb000 rw-p 00000000 00:00 0                              [anon:.bss]
        77cc400000-77cd400000 ---p 00000000 00:00 0 
        77cd407000-77cd46b000 rw-p 00000000 00:00 0                              [anon:dalvik-indirect ref table]
        77cd46b000-77cd46d000 r--p 00000000 fe:02 2487                           /system/lib64/android.hidl.token@1.0-utils.so
        77cd46d000-77cd46e000 r-xp 00002000 fe:02 2487                           /system/lib64/android.hidl.token@1.0-utils.so
        77cd46e000-77cd46f000 r--p 00003000 fe:02 2487                           /system/lib64/android.hidl.token@1.0-utils.so
        77cd46f000-77cd470000 rw-p 00003000 fe:02 2487                           /system/lib64/android.hidl.token@1.0-utils.so
        77cd481000-77cd498000 r--p 00000000 fe:02 2374                           /system/lib64/android.hardware.cas@1.0.so
        77cd498000-77cd4b3000 r-xp 00017000 fe:02 2374                           /system/lib64/android.hardware.cas@1.0.so
        77cd4b3000-77cd4b8000 r--p 00032000 fe:02 2374                           /system/lib64/android.hardware.cas@1.0.so
        77cd4b8000-77cd4b9000 rw-p 00036000 fe:02 2374                           /system/lib64/android.hardware.cas@1.0.so
        77cd4d1000-77cd517000 r--p 00000000 fe:02 2578                           /system/lib64/libaudioclient.so
        77cd517000-77cd5a6000 r-xp 00046000 fe:02 2578                           /system/lib64/libaudioclient.so
        77cd5a6000-77cd5b2000 r--p 000d5000 fe:02 2578                           /system/lib64/libaudioclient.so
        77cd5b2000-77cd5b3000 rw-p 000e0000 fe:02 2578                           /system/lib64/libaudioclient.so
        77cd5c0000-77cd600000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cd600000-77cfa00000 ---p 00000000 00:00 0 
        77cfa00000-77cfa40000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfa40000-77cfa52000 r--p 00000000 fe:02 2604                           /system/lib64/libbase.so
        77cfa52000-77cfa7e000 r-xp 00012000 fe:02 2604                           /system/lib64/libbase.so
        77cfa7e000-77cfa7f000 r--p 0003e000 fe:02 2604                           /system/lib64/libbase.so
        77cfa7f000-77cfa80000 rw-p 0003e000 fe:02 2604                           /system/lib64/libbase.so
        77cfa84000-77cfaa4000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfaa4000-77cfaa7000 r--p 00000000 fe:02 2853                           /system/lib64/libnetd_client.so
        77cfaa7000-77cfaac000 r-xp 00003000 fe:02 2853                           /system/lib64/libnetd_client.so
        77cfaac000-77cfaad000 r--p 00008000 fe:02 2853                           /system/lib64/libnetd_client.so
        77cfaad000-77cfaae000 rw-p 00008000 fe:02 2853                           /system/lib64/libnetd_client.so
        77cfac0000-77cfac4000 r--p 00000000 fe:02 2850                           /system/lib64/libnativewindow.so
        77cfac4000-77cfac7000 r-xp 00004000 fe:02 2850                           /system/lib64/libnativewindow.so
        77cfac7000-77cfac8000 r--p 00007000 fe:02 2850                           /system/lib64/libnativewindow.so
        77cfad8000-77cfb18000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfb18000-77cfb1b000 r--p 00000000 fe:02 2734                           /system/lib64/libhardware_legacy.so
        77cfb1b000-77cfb1e000 r-xp 00003000 fe:02 2734                           /system/lib64/libhardware_legacy.so
        77cfb1e000-77cfb1f000 r--p 00006000 fe:02 2734                           /system/lib64/libhardware_legacy.so
        77cfb1f000-77cfb20000 rw-p 00006000 fe:02 2734                           /system/lib64/libhardware_legacy.so
        77cfb2b000-77cfb6b000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfb6b000-77cfb6d000 r--p 00000000 fe:02 2708                           /system/lib64/libfmq.so
        77cfb6d000-77cfb6e000 r-xp 00002000 fe:02 2708                           /system/lib64/libfmq.so
        77cfb6e000-77cfb6f000 r--p 00003000 fe:02 2708                           /system/lib64/libfmq.so
        77cfb78000-77cfbb8000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfbb8000-77cfbb9000 r--p 00000000 fe:02 2652                           /system/lib64/libcodec2_hidl_client@1.1.so
        77cfbb9000-77cfbbb000 r-xp 00001000 fe:02 2652                           /system/lib64/libcodec2_hidl_client@1.1.so
        77cfbbb000-77cfbbc000 r--p 00003000 fe:02 2652                           /system/lib64/libcodec2_hidl_client@1.1.so
        77cfbc0000-77cfbc3000 r--p 00000000 fe:02 2745                           /system/lib64/libhidlmemory.so
        77cfbc3000-77cfbc5000 r-xp 00003000 fe:02 2745                           /system/lib64/libhidlmemory.so
        77cfbc5000-77cfbc6000 r--p 00005000 fe:02 2745                           /system/lib64/libhidlmemory.so
        77cfbc6000-77cfbc7000 rw-p 00005000 fe:02 2745                           /system/lib64/libhidlmemory.so
        77cfbd8000-77cfc18000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfc18000-77cfc23000 r--p 00000000 fe:02 2772                           /system/lib64/libjpeg-alpha.so
        77cfc23000-77cfc75000 r-xp 0000b000 fe:02 2772                           /system/lib64/libjpeg-alpha.so
        77cfc75000-77cfc76000 r--p 0005d000 fe:02 2772                           /system/lib64/libjpeg-alpha.so
        77cfc76000-77cfc77000 rw-p 0005d000 fe:02 2772                           /system/lib64/libjpeg-alpha.so
        77cfc80000-77cfcb4000 r--p 00000000 fe:02 2892                           /system/lib64/libprotobuf-cpp-lite.so
        77cfcb4000-77cfcf9000 r-xp 00034000 fe:02 2892                           /system/lib64/libprotobuf-cpp-lite.so
        77cfcf9000-77cfcfb000 r--p 00079000 fe:02 2892                           /system/lib64/libprotobuf-cpp-lite.so
        77cfcfb000-77cfcfc000 rw-p 0007a000 fe:02 2892                           /system/lib64/libprotobuf-cpp-lite.so
        77cfd0c000-77cfd2c000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfd2c000-77cfd32000 r--p 00000000 fe:02 2600                           /system/lib64/libaudioutilmtk.so
        77cfd32000-77cfd3b000 r-xp 00006000 fe:02 2600                           /system/lib64/libaudioutilmtk.so
        77cfd3b000-77cfd3c000 r--p 0000f000 fe:02 2600                           /system/lib64/libaudioutilmtk.so
        77cfd3c000-77cfd3d000 rw-p 0000f000 fe:02 2600                           /system/lib64/libaudioutilmtk.so
        77cfd4b000-77cfd5f000 r--p 00000000 fe:02 2550                           /system/lib64/libRScpp.so
        77cfd5f000-77cfd8c000 r-xp 00014000 fe:02 2550                           /system/lib64/libRScpp.so
        77cfd8c000-77cfd8d000 r--p 00041000 fe:02 2550                           /system/lib64/libRScpp.so
        77cfd8d000-77cfd8e000 rw-p 00041000 fe:02 2550                           /system/lib64/libRScpp.so
        77cfda7000-77cfdc7000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfdc7000-77cfdd2000 r--p 00000000 fe:02 2627                           /system/lib64/libbufferhubqueue.so
        77cfdd2000-77cfde2000 r-xp 0000b000 fe:02 2627                           /system/lib64/libbufferhubqueue.so
        77cfde2000-77cfde3000 r--p 0001b000 fe:02 2627                           /system/lib64/libbufferhubqueue.so
        77cfde3000-77cfde4000 rw-p 0001b000 fe:02 2627                           /system/lib64/libbufferhubqueue.so
        77cfded000-77cfe0d000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfe0d000-77cfe19000 r--p 00000000 fe:02 2379                           /system/lib64/android.hardware.configstore@1.1.so
        77cfe19000-77cfe22000 r-xp 0000c000 fe:02 2379                           /system/lib64/android.hardware.configstore@1.1.so
        77cfe22000-77cfe24000 r--p 00015000 fe:02 2379                           /system/lib64/android.hardware.configstore@1.1.so
        77cfe24000-77cfe25000 rw-p 00016000 fe:02 2379                           /system/lib64/android.hardware.configstore@1.1.so
        77cfe25000-77cfe3a000 r--s 00167000 fe:02 190                            /system/app/mediatek-res/mediatek-res.apk
        77cfe3a000-77cfe5a000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfe5a000-77cfe5b000 r--p 00000000 fe:02 2919                           /system/lib64/libshmemcompat.so
        77cfe5b000-77cfe5d000 r-xp 00001000 fe:02 2919                           /system/lib64/libshmemcompat.so
        77cfe5d000-77cfe5e000 r--p 00003000 fe:02 2919                           /system/lib64/libshmemcompat.so
        77cfe65000-77cfe85000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cfe85000-77cfec2000 r--p 00000000 fe:02 2654                           /system/lib64/libcodec2_vndk.so
        77cfec2000-77cff29000 r-xp 0003d000 fe:02 2654                           /system/lib64/libcodec2_vndk.so
        77cff29000-77cff2d000 r--p 000a4000 fe:02 2654                           /system/lib64/libcodec2_vndk.so
        77cff2d000-77cff2e000 rw-p 000a7000 fe:02 2654                           /system/lib64/libcodec2_vndk.so
        77cff2e000-77cff2f000 rw-p 00000000 00:00 0                              [anon:.bss]
        77cff2f000-77cff6f000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77cff6f000-77cff70000 ---p 00000000 00:00 0 
        77cff70000-77cff71000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26627]
        77cff71000-77cff84000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26627]
        77cff84000-77cff85000 ---p 00000000 00:00 0 
        77cff85000-77cff8e000 r--p 00000000 fe:02 2848                           /system/lib64/libnativedisplay.so
        77cff8e000-77cff97000 r-xp 00009000 fe:02 2848                           /system/lib64/libnativedisplay.so
        77cff97000-77cff98000 r--p 00012000 fe:02 2848                           /system/lib64/libnativedisplay.so
        77cff98000-77cff99000 rw-p 00012000 fe:02 2848                           /system/lib64/libnativedisplay.so
        77cffaa000-77cffab000 ---p 00000000 00:00 0 
        77cffab000-77cffac000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26626]
        77cffac000-77cffbf000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26626]
        77cffbf000-77cffc0000 ---p 00000000 00:00 0 
        77cffc0000-77cffc1000 r--p 00000000 fe:02 2743                           /system/lib64/libhidlallocatorutils.so
        77cffc1000-77cffc2000 r-xp 00001000 fe:02 2743                           /system/lib64/libhidlallocatorutils.so
        77cffc2000-77cffc3000 r--p 00002000 fe:02 2743                           /system/lib64/libhidlallocatorutils.so
        77cffd4000-77cffd5000 ---p 00000000 00:00 0 
        77cffd5000-77cffd6000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26625]
        77cffd6000-77cffe9000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26625]
        77cffe9000-77cffeb000 ---p 00000000 00:00 0 
        77cffeb000-77cffec000 ---p 00000000 00:00 0                              [anon:stack_and_tls:26624]
        77cffec000-77cffff000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:26624]
        77cffff000-77d0000000 ---p 00000000 00:00 0 
        77d0000000-77d1c00000 ---p 00000000 00:00 0 
        77d1c09000-77d1c6d000 rw-p 00000000 00:00 0                              [anon:dalvik-indirect ref table]
        77d1c6d000-77d1c6e000 r--p 00000000 fe:02 2486                           /system/lib64/android.hidl.safe_union@1.0.so
        77d1c6e000-77d1c6f000 r-xp 00001000 fe:02 2486                           /system/lib64/android.hidl.safe_union@1.0.so
        77d1c6f000-77d1c70000 r--p 00002000 fe:02 2486                           /system/lib64/android.hidl.safe_union@1.0.so
        77d1c70000-77d1c71000 ---p 00000000 00:00 0 
        77d1c71000-77d1c79000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1c79000-77d1c99000 r--s 00000000 00:10 99                             /dev/__properties__/u:object_r:build_vendor_prop:s0
        77d1c99000-77d1c9b000 r--p 00000000 fe:02 2375                           /system/lib64/android.hardware.common-V2-ndk.so
        77d1c9b000-77d1c9d000 r-xp 00002000 fe:02 2375                           /system/lib64/android.hardware.common-V2-ndk.so
        77d1c9d000-77d1c9e000 r--p 00004000 fe:02 2375                           /system/lib64/android.hardware.common-V2-ndk.so
        77d1c9e000-77d1c9f000 rw-p 00004000 fe:02 2375                           /system/lib64/android.hardware.common-V2-ndk.so
        77d1c9f000-77d1ca0000 ---p 00000000 00:00 0 
        77d1ca0000-77d1ca8000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1ca8000-77d1cc8000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1cc8000-77d1cdd000 r--p 00000000 fe:02 2436                           /system/lib64/android.hardware.media.c2@1.2.so
        77d1cdd000-77d1cf1000 r-xp 00015000 fe:02 2436                           /system/lib64/android.hardware.media.c2@1.2.so
        77d1cf1000-77d1cf5000 r--p 00029000 fe:02 2436                           /system/lib64/android.hardware.media.c2@1.2.so
        77d1cf5000-77d1cf6000 rw-p 0002c000 fe:02 2436                           /system/lib64/android.hardware.media.c2@1.2.so
        77d1cf6000-77d1d16000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1d16000-77d1d24000 r--p 00000000 fe:02 2979                           /system/lib64/libutils.so
        77d1d24000-77d1d31000 r-xp 0000e000 fe:02 2979                           /system/lib64/libutils.so
        77d1d31000-77d1d32000 r--p 0001b000 fe:02 2979                           /system/lib64/libutils.so
        77d1d32000-77d1d33000 rw-p 0001b000 fe:02 2979                           /system/lib64/libutils.so
        77d1d35000-77d1d36000 ---p 00000000 00:00 0 
        77d1d36000-77d1d3e000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1d3e000-77d1d5e000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1d5e000-77d1d60000 r--p 00000000 fe:02 2725                           /system/lib64/libgralloc_extra_sys.so
        77d1d60000-77d1d62000 r-xp 00002000 fe:02 2725                           /system/lib64/libgralloc_extra_sys.so
        77d1d62000-77d1d63000 r--p 00004000 fe:02 2725                           /system/lib64/libgralloc_extra_sys.so
        77d1d63000-77d1d64000 rw-p 00004000 fe:02 2725                           /system/lib64/libgralloc_extra_sys.so
        77d1d64000-77d1d65000 ---p 00000000 00:00 0 
        77d1d65000-77d1d6d000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1d6d000-77d1d6e000 ---p 00000000 00:00 0 
        77d1d6e000-77d1d76000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1d76000-77d1d96000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1d96000-77d1d97000 r--p 00000000 fe:02 2849                           /system/lib64/libnativeloader_lazy.so
        77d1d97000-77d1d98000 r-xp 00001000 fe:02 2849                           /system/lib64/libnativeloader_lazy.so
        77d1d98000-77d1d99000 r--p 00002000 fe:02 2849                           /system/lib64/libnativeloader_lazy.so
        77d1d99000-77d1d9a000 rw-p 00002000 fe:02 2849                           /system/lib64/libnativeloader_lazy.so
        77d1da0000-77d1da1000 ---p 00000000 00:00 0 
        77d1da1000-77d1da9000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1da9000-77d1de9000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1de9000-77d1dea000 r--p 00000000 fe:02 2569                           /system/lib64/libandroid_runtime_lazy.so
        77d1dea000-77d1deb000 r-xp 00001000 fe:02 2569                           /system/lib64/libandroid_runtime_lazy.so
        77d1deb000-77d1dec000 r--p 00002000 fe:02 2569                           /system/lib64/libandroid_runtime_lazy.so
        77d1dec000-77d1ded000 rw-p 00002000 fe:02 2569                           /system/lib64/libandroid_runtime_lazy.so
        77d1dee000-77d1def000 ---p 00000000 00:00 0 
        77d1def000-77d1df7000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1df7000-77d1df8000 ---p 00000000 00:00 0 
        77d1df8000-77d1e00000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1e00000-77d1e3b000 r--s 00000000 07:70 14                             /apex/com.android.tzdata/etc/icu/icu_tzdata.dat
        77d1e3b000-77d1e3c000 r--p 00000000 fe:02 2988                           /system/lib64/libvndksupport.so
        77d1e3c000-77d1e3d000 r-xp 00001000 fe:02 2988                           /system/lib64/libvndksupport.so
        77d1e3d000-77d1e3e000 r--p 00002000 fe:02 2988                           /system/lib64/libvndksupport.so
        77d1e3e000-77d1e3f000 rw-p 00002000 fe:02 2988                           /system/lib64/libvndksupport.so
        77d1e43000-77d1e48000 r--p 00000000 fe:02 2670                           /system/lib64/libdebuggerd_client.so
        77d1e48000-77d1e4d000 r-xp 00005000 fe:02 2670                           /system/lib64/libdebuggerd_client.so
        77d1e4d000-77d1e4e000 r--p 0000a000 fe:02 2670                           /system/lib64/libdebuggerd_client.so
        77d1e4f000-77d1e50000 ---p 00000000 00:00 0 
        77d1e50000-77d1e58000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1e58000-77d1e59000 ---p 00000000 00:00 0 
        77d1e59000-77d1e61000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1e61000-77d1e81000 rw-p 00000000 00:00 0                              [anon:dalvik-LinearAlloc]
        77d1e9a000-77d1e9f000 r--p 00000000 fe:02 2489                           /system/lib64/android.media.audio.common.types-V1-cpp.so
        77d1e9f000-77d1ea7000 r-xp 00005000 fe:02 2489                           /system/lib64/android.media.audio.common.types-V1-cpp.so
        77d1ea7000-77d1ea8000 r--p 0000d000 fe:02 2489                           /system/lib64/android.media.audio.common.types-V1-cpp.so
        77d1ea8000-77d1ea9000 rw-p 0000d000 fe:02 2489                           /system/lib64/android.media.audio.common.types-V1-cpp.so
        77d1ea9000-77d1eaa000 ---p 00000000 00:00 0 
        77d1eaa000-77d1eb2000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d1ede000-77d1f20000 r--p 00000000 fe:02 2677                           /system/lib64/libdng_sdk.so
        77d1f20000-77d1fb8000 r-xp 00042000 fe:02 2677                           /system/lib64/libdng_sdk.so
        77d1fb8000-77d1fbe000 r--p 000da000 fe:02 2677                           /system/lib64/libdng_sdk.so
        77d1fbe000-77d1fbf000 rw-p 000df000 fe:02 2677                           /system/lib64/libdng_sdk.so
        77d1fc0000-77d1fc7000 r--s 0101c000 fe:23 463181                         /data/app/~~cslEyM19bfeNdwefiZ7Uww==/com.tencent.mobileqq--cBKVgnG1B8HCpLv3FI57A==/base.apk
        77d1fea000-77d1feb000 r--p 00000000 fe:02 2531                           /system/lib64/libETC1.so
        77d1feb000-77d1fed000 r-xp 00001000 fe:02 2531                           /system/lib64/libETC1.so
        77d1fed000-77d1fee000 r--p 00003000 fe:02 2531                           /system/lib64/libETC1.so
        77d1ff3000-77d1ff4000 ---p 00000000 00:00 0 
        77d1ff4000-77d1ffc000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d200f000-77d2092000 r--p 00000000 fe:02 2937                           /system/lib64/libstagefright.so
        77d2092000-77d21d8000 r-xp 00083000 fe:02 2937                           /system/lib64/libstagefright.so
        77d21d8000-77d21e8000 r--p 001c9000 fe:02 2937                           /system/lib64/libstagefright.so
        77d21e8000-77d21e9000 rw-p 001d8000 fe:02 2937                           /system/lib64/libstagefright.so
        77d21e9000-77d21ea000 rwxp 00000000 00:00 0                              [anon:shadowhook-enter]
        77d21ea000-77d21eb000 ---p 00000000 00:00 0 
        77d21eb000-77d21f3000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d2229000-77d224f000 r--p 00000000 fe:02 2973                           /system/lib64/libui.so
        77d224f000-77d2276000 r-xp 00026000 fe:02 2973                           /system/lib64/libui.so
        77d2276000-77d2279000 r--p 0004d000 fe:02 2973                           /system/lib64/libui.so
        77d2279000-77d227a000 rw-p 0004f000 fe:02 2973                           /system/lib64/libui.so
        77d227a000-77d227b000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d227b000-77d227c000 rwxp 00000000 00:00 0                              [anon:shadowhook-exit]
        77d22a8000-77d22aa000 r--p 00000000 fe:02 2808                           /system/lib64/libmedia_omx_client.so
        77d22aa000-77d22ad000 r-xp 00002000 fe:02 2808                           /system/lib64/libmedia_omx_client.so
        77d22ad000-77d22ae000 r--p 00005000 fe:02 2808                           /system/lib64/libmedia_omx_client.so
        77d22ae000-77d22af000 rwxp 00000000 00:00 0                              [anon:shadowhook-enter]
        77d22af000-77d22b0000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d22c4000-77d22cc000 r--p 00000000 fe:02 2854                           /system/lib64/libnetdutils.so
        77d22cc000-77d22da000 r-xp 00008000 fe:02 2854                           /system/lib64/libnetdutils.so
        77d22da000-77d22db000 r--p 00016000 fe:02 2854                           /system/lib64/libnetdutils.so
        77d22db000-77d22dc000 rw-p 00016000 fe:02 2854                           /system/lib64/libnetdutils.so
        77d22dc000-77d22dd000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d22dd000-77d22de000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d230a000-77d2313000 r--p 00000000 fe:02 2482                           /system/lib64/android.hidl.allocator@1.0.so
        77d2313000-77d231b000 r-xp 00009000 fe:02 2482                           /system/lib64/android.hidl.allocator@1.0.so
        77d231b000-77d231d000 r--p 00011000 fe:02 2482                           /system/lib64/android.hidl.allocator@1.0.so
        77d231d000-77d231e000 rw-p 00012000 fe:02 2482                           /system/lib64/android.hidl.allocator@1.0.so
        77d231e000-77d231f000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2343000-77d2355000 r--p 00000000 fe:02 3009                           /system/lib64/libvulkan.so
        77d2355000-77d236d000 r-xp 00012000 fe:02 3009                           /system/lib64/libvulkan.so
        77d236d000-77d236f000 r--p 0002a000 fe:02 3009                           /system/lib64/libvulkan.so
        77d236f000-77d2370000 rw-p 0002b000 fe:02 3009                           /system/lib64/libvulkan.so
        77d2370000-77d2372000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2386000-77d2387000 r--p 00000000 fe:02 2889                           /system/lib64/libprocinfo.so
        77d2387000-77d2388000 r-xp 00001000 fe:02 2889                           /system/lib64/libprocinfo.so
        77d2388000-77d2389000 r--p 00002000 fe:02 2889                           /system/lib64/libprocinfo.so
        77d2389000-77d238b000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2397000-77d23fb000 rw-p 00000000 00:00 0                              [anon:linker_alloc]
        77d23fb000-77d23fd000 r--p 00000000 fe:02 3035                           /system/lib64/server_configurable_flags.so
        77d23fd000-77d23ff000 r-xp 00002000 fe:02 3035                           /system/lib64/server_configurable_flags.so
        77d23ff000-77d2400000 r--p 00004000 fe:02 3035                           /system/lib64/server_configurable_flags.so
        77d2400000-77d2415000 r--p 00000000 fe:02 2356                           /system/lib64/android.hardware.camera.device@3.2.so
        77d2415000-77d242b000 r-xp 00015000 fe:02 2356                           /system/lib64/android.hardware.camera.device@3.2.so
        77d242b000-77d242f000 r--p 0002b000 fe:02 2356                           /system/lib64/android.hardware.camera.device@3.2.so
        77d242f000-77d2430000 rw-p 0002e000 fe:02 2356                           /system/lib64/android.hardware.camera.device@3.2.so
        77d2430000-77d2432000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2456000-77d247d000 r--p 00000000 fe:02 2385                           /system/lib64/android.hardware.drm@1.2.so
        77d247d000-77d24a7000 r-xp 00027000 fe:02 2385                           /system/lib64/android.hardware.drm@1.2.so
        77d24a7000-77d24af000 r--p 00051000 fe:02 2385                           /system/lib64/android.hardware.drm@1.2.so
        77d24af000-77d24b0000 rw-p 00058000 fe:02 2385                           /system/lib64/android.hardware.drm@1.2.so
        77d24f0000-77d24fc000 r--p 00000000 07:78 29                             /apex/com.android.i18n/lib64/libicu.so
        77d24fc000-77d24ff000 r-xp 0000c000 07:78 29                             /apex/com.android.i18n/lib64/libicu.so
        77d24ff000-77d2500000 r--p 0000f000 07:78 29                             /apex/com.android.i18n/lib64/libicu.so
        77d2500000-77d2502000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2512000-77d251f000 r--p 00000000 fe:02 2601                           /system/lib64/libaudioutils.so
        77d251f000-77d253b000 r-xp 0000d000 fe:02 2601                           /system/lib64/libaudioutils.so
        77d253b000-77d253c000 r--p 00029000 fe:02 2601                           /system/lib64/libaudioutils.so
        77d253c000-77d253e000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2542000-77d2555000 r--p 00000000 fe:02 2435                           /system/lib64/android.hardware.media.c2@1.1.so
        77d2555000-77d2568000 r-xp 00013000 fe:02 2435                           /system/lib64/android.hardware.media.c2@1.1.so
        77d2568000-77d256c000 r--p 00026000 fe:02 2435                           /system/lib64/andr").append("oid.hardware.media.c2@1.1.so
        77d256c000-77d256d000 rw-p 00029000 fe:02 2435                           /system/lib64/android.hardware.media.c2@1.1.so
        77d256d000-77d256e000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d256e000-77d256f000 rwxp 00000000 00:00 0 
        77d256f000-77d2570000 r--p 00000000 00:00 0                              [anon:dalvik-DEX data]
        77d2588000-77d2595000 r--p 00000000 fe:02 2804                           /system/lib64/libmedia_helper.so
        77d2595000-77d25a5000 r-xp 0000d000 fe:02 2804                           /system/lib64/libmedia_helper.so
        77d25a5000-77d25a6000 r--p 0001d000 fe:02 2804                           /system/lib64/libmedia_helper.so
        77d25a6000-77d25a7000 rwxp 00000000 00:00 0                              [anon:shadowhook-enter]
        77d25db000-77d25e3000 r--p 00000000 fe:02 3024                           /system/lib64/libziparchive.so
        77d25e3000-77d25ee000 r-xp 00008000 fe:02 3024                           /system/lib64/libziparchive.so
        77d25ee000-77d25ef000 r--p 00013000 fe:02 3024                           /system/lib64/libziparchive.so
        77d25ef000-77d25f0000 r--s 00000000 fe:23 3850                           /data/resource-cache/data@resource-cache@com.android.systemui-accent-cmVX.frro@idmap
        77d25f0000-77d25f1000 r--s 00000000 fe:23 3852                           /data/resource-cache/data@resource-cache@com.android.systemui-neutral-J0dW.frro@idmap
        77d2611000-77d2624000 r--p 00000000 fe:02 2382                           /system/lib64/android.hardware.drm-V1-ndk.so
        77d2624000-77d263c000 r-xp 00013000 fe:02 2382                           /system/lib64/android.hardware.drm-V1-ndk.so
        77d263c000-77d263e000 r--p 0002b000 fe:02 2382                           /system/lib64/android.hardware.drm-V1-ndk.so
        77d263e000-77d263f000 rw-p 0002c000 fe:02 2382                           /system/lib64/android.hardware.drm-V1-ndk.so
        77d2667000-77d266b000 r--p 00000000 fe:02 2962                           /system/lib64/libtimeinstate.so
        77d266b000-77d2674000 r-xp 00004000 fe:02 2962                           /system/lib64/libtimeinstate.so
        77d2674000-77d2675000 r--p 0000d000 fe:02 2962                           /system/lib64/libtimeinstate.so
        77d2675000-77d2676000 rw-p 0000d000 fe:02 2962                           /system/lib64/libtimeinstate.so
        77d2676000-77d2677000 r--s 00000000 fe:01 1666                           /product/overlay/GestureLineOverlay.apk
        77d2677000-77d2678000 r--s 00003000 fe:01 1666                           /product/overlay/GestureLineOverlay.apk
        77d2678000-77d2679000 r--s 00000000 fe:23 2804                           /data/resource-cache/product@overlay@GestureLineOverlay.apk@idmap
        77d268d000-77d269a000 r--p 00000000 fe:02 2378                           /system/lib64/android.hardware.configstore@1.0.so
        77d269a000-77d26a6000 r-xp 0000d000 fe:02 2378                           /system/lib64/android.hardware.configstore@1.0.so
        77d26a6000-77d26a8000 r--p 00019000 fe:02 2378                           /system/lib64/android.hardware.configstore@1.0.so
        77d26a8000-77d26a9000 rw-p 0001a000 fe:02 2378                           /system/lib64/android.hardware.configstore@1.0.so
        77d26a9000-77d26aa000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d26e6000-77d26ef000 r--p 00000000 fe:02 2823                           /system/lib64/libmeminfo.so
        77d26ef000-77d26fb000 r-xp 00009000 fe:02 2823                           /system/lib64/libmeminfo.so
        77d26fb000-77d26fc000 r--p 00015000 fe:02 2823                           /system/lib64/libmeminfo.so
        77d26fc000-77d26fd000 rw-p 00015000 fe:02 2823                           /system/lib64/libmeminfo.so
        77d2709000-77d270b000 r--p 00000000 fe:02 2605                           /system/lib64/libbattery.so
        77d270b000-77d270d000 r-xp 00002000 fe:02 2605                           /system/lib64/libbattery.so
        77d270d000-77d270e000 r--p 00004000 fe:02 2605                           /system/lib64/libbattery.so
        77d270e000-77d270f000 rw-p 00000000 00:00 0 
        77d276c000-77d2772000 r--p 00000000 fe:02 2803                           /system/lib64/libmedia_codeclist.so
        77d2772000-77d2779000 r-xp 00006000 fe:02 2803                           /system/lib64/libmedia_codeclist.so
        77d2779000-77d277b000 r--p 0000d000 fe:02 2803                           /system/lib64/libmedia_codeclist.so
        77d277b000-77d277c000 rw-p 0000e000 fe:02 2803                           /system/lib64/libmedia_codeclist.so
        77d2785000-77d279a000 r--p 00000000 fe:02 2433                           /system/lib64/android.hardware.media.bufferpool@2.0.so
        77d279a000-77d27af000 r-xp 00015000 fe:02 2433                           /system/lib64/android.hardware.media.bufferpool@2.0.so
        77d27af000-77d27b4000 r--p 0002a000 fe:02 2433                           /system/lib64/android.hardware.media.bufferpool@2.0.so
        77d27b4000-77d27b5000 rw-p 0002e000 fe:02 2433                           /system/lib64/android.hardware.media.bufferpool@2.0.so
        77d27c4000-77d27cb000 r--p 00000000 fe:02 2950                           /system/lib64/libstagefright_xmlparser.so
        77d27cb000-77d27db000 r-xp 00007000 fe:02 2950                           /system/lib64/libstagefright_xmlparser.so
        77d27db000-77d27dc000 r--p 00017000 fe:02 2950                           /system/lib64/libstagefright_xmlparser.so
        77d27dc000-77d27dd000 rw-p 00017000 fe:02 2950                           /system/lib64/libstagefright_xmlparser.so
        77d2810000-77d2817000 r--p 00000000 fe:02 2592                           /system/lib64/libaudiopolicy.so
        77d2817000-77d2825000 r-xp 00007000 fe:02 2592                           /system/lib64/libaudiopolicy.so
        77d2825000-77d2826000 r--p 00015000 fe:02 2592                           /system/lib64/libaudiopolicy.so
        77d2851000-77d2862000 r--p 00000000 fe:02 2871                           /system/lib64/libpdx_default_transport.so
        77d2862000-77d2876000 r-xp 00011000 fe:02 2871                           /system/lib64/libpdx_default_transport.so
        77d2876000-77d2877000 r--p 00025000 fe:02 2871                           /system/lib64/libpdx_default_transport.so
        77d2877000-77d2878000 rw-p 00025000 fe:02 2871                           /system/lib64/libpdx_default_transport.so
        77d2879000-77d287a000 r--s 00078000 fe:10 28                             /apex/com.android.media/javalib/updatable-media.jar
        77d2882000-77d28d2000 r--p 00000000 fe:02 2610                           /system/lib64/libbinder.so
        77d28d2000-77d292f000 r-xp 00050000 fe:02 2610                           /system/lib64/libbinder.so
        77d292f000-77d293d000 r--p 000ad000 fe:02 2610                           /system/lib64/libbinder.so
        77d293d000-77d293e000 rw-p 000ba000 fe:02 2610                           /system/lib64/libbinder.so
        77d293e000-77d293f000 r--s 000a6000 fe:08 19                             /apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar
        77d2947000-77d2958000 r--p 00000000 fe:02 2939                           /system/lib64/libstagefright_bufferpool@2.0.1.so
        77d2958000-77d2971000 r-xp 00011000 fe:02 2939                           /system/lib64/libstagefright_bufferpool@2.0.1.so
        77d2971000-77d2973000 r--p 0002a000 fe:02 2939                           /system/lib64/libstagefright_bufferpool@2.0.1.so
        77d2973000-77d2974000 rw-p 0002b000 fe:02 2939                           /system/lib64/libstagefright_bufferpool@2.0.1.so
        77d2974000-77d2975000 r--s 00071000 fe:1d 21                             /apex/com.android.conscrypt/javalib/conscrypt.jar
        77d298d000-77d298f000 r--p 00000000 fe:02 2933                           /system/lib64/libspeexresampler.so
        77d298f000-77d2993000 r-xp 00002000 fe:02 2933                           /system/lib64/libspeexresampler.so
        77d2993000-77d2994000 r--p 00006000 fe:02 2933                           /system/lib64/libspeexresampler.so
        77d29e0000-77d29e9000 r--p 00000000 fe:02 2403                           /system/lib64/android.hardware.graphics.allocator@4.0.so
        77d29e9000-77d29f0000 r-xp 00009000 fe:02 2403                           /system/lib64/android.hardware.graphics.allocator@4.0.so
        77d29f0000-77d29f2000 r--p 00010000 fe:02 2403                           /system/lib64/android.hardware.graphics.allocator@4.0.so
        77d29f2000-77d29f3000 rw-p 00011000 fe:02 2403                           /system/lib64/android.hardware.graphics.allocator@4.0.so
        77d29f3000-77d29f4000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d2a0a000-77d2a38000 r--p 00000000 fe:02 2914                           /system/lib64/libsfplugin_ccodec.so
        77d2a38000-77d2ab8000 r-xp 0002e000 fe:02 2914                           /system/lib64/libsfplugin_ccodec.so
        77d2ab8000-77d2abf000 r--p 000ae000 fe:02 2914                           /system/lib64/libsfplugin_ccodec.so
        77d2abf000-77d2ac0000 rw-p 000b4000 fe:02 2914                           /system/lib64/libsfplugin_ccodec.so
        77d2ad4000-77d2adb000 r--p 00000000 fe:02 2940                           /system/lib64/libstagefright_bufferqueue_helper.so
        77d2adb000-77d2ae8000 r-xp 00007000 fe:02 2940                           /system/lib64/libstagefright_bufferqueue_helper.so
        77d2ae8000-77d2ae9000 r--p 00014000 fe:02 2940                           /system/lib64/libstagefright_bufferqueue_helper.so
        77d2aea000-77d2aec000 r--s 002b7000 07:78 16                             /apex/com.android.i18n/javalib/core-icu4j.jar
        77d2b34000-77d2b35000 r--p 00000000 fe:02 2438                           /system/lib64/android.hardware.media@1.0.so
        77d2b35000-77d2b36000 r-xp 00001000 fe:02 2438                           /system/lib64/android.hardware.media@1.0.so
        77d2b36000-77d2b37000 r--p 00002000 fe:02 2438                           /system/lib64/android.hardware.media@1.0.so
        77d2b48000-77d2b55000 r--p 00000000 fe:02 2830                           /system/lib64/libminikin.so
        77d2b55000-77d2b7c000 r-xp 0000d000 fe:02 2830                           /system/lib64/libminikin.so
        77d2b7c000-77d2b7d000 r--p 00034000 fe:02 2830                           /system/lib64/libminikin.so
        77d2b7d000-77d2b7e000 rw-p 00034000 fe:02 2830                           /system/lib64/libminikin.so
        77d2b93000-77d2b95000 r--p 00000000 fe:02 2978                           /system/lib64/libusbhost.so
        77d2b95000-77d2b98000 r-xp 00002000 fe:02 2978                           /system/lib64/libusbhost.so
        77d2b98000-77d2b99000 r--p 00005000 fe:02 2978                           /system/lib64/libusbhost.so
        77d2bc3000-77d2bcf000 r--p 00000000 fe:02 2905                           /system/lib64/libsensor.so
        77d2bcf000-77d2bd8000 r-xp 0000c000 fe:02 2905                           /system/lib64/libsensor.so
        77d2bd8000-77d2bdb000 r--p 00015000 fe:02 2905                           /system/lib64/libsensor.so
        77d2bdb000-77d2bdc000 rw-p 00017000 fe:02 2905                           /system/lib64/libsensor.so
        77d2c26000-77d2c81000 r--p 00000000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2c81000-77d2cfe000 r-xp 0005b000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2cfe000-77d2d5b000 --xp 000d8000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2d5b000-77d2d60000 r-xp 00135000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2d60000-77d2d70000 r--p 0013a000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2d70000-77d2d71000 rw-p 00149000 fe:02 2661                           /system/lib64/libcrypto.so
        77d2d71000-77d2d77000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d2dc2000-77d2dd6000 r--p 00000000 fe:02 2530                           /system/lib64/libEGL.so
        77d2dd6000-77d2def000 r-xp 00014000 fe:02 2530                           /system/lib64/libEGL.so
        77d2def000-77d2df4000 r--p 0002d000 fe:02 2530                           /system/lib64/libEGL.so
        77d2df4000-77d2df5000 rw-p 00031000 fe:02 2530                           /system/lib64/libEGL.so
        77d2df5000-77d2dfd000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d2e00000-77d5400000 ---p 00000000 00:00 0 
        77d5452000-77d5465000 r--p 00000000 fe:02 2534                           /system/lib64/libGLESv2.so
        77d5465000-77d546c000 r-xp 00013000 fe:02 2534                           /system/lib64/libGLESv2.so
        77d546c000-77d546d000 r--p 0001a000 fe:02 2534                           /system/lib64/libGLESv2.so
        77d549d000-77d54c0000 r--p 00000000 fe:02 2934                           /system/lib64/libsqlite.so
        77d54c0000-77d55ba000 r-xp 00023000 fe:02 2934                           /system/lib64/libsqlite.so
        77d55ba000-77d55bc000 r--p 0011d000 fe:02 2934                           /system/lib64/libsqlite.so
        77d55bc000-77d55bf000 rw-p 0011e000 fe:02 2934                           /system/lib64/libsqlite.so
        77d55bf000-77d55c0000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d5600000-77d5e00000 ---p 00000000 00:00 0 
        77d5e54000-77d5e59000 r--p 00000000 fe:02 2572                           /system/lib64/libappfuse.so
        77d5e59000-77d5e60000 r-xp 00005000 fe:02 2572                           /system/lib64/libappfuse.so
        77d5e60000-77d5e61000 r--p 0000c000 fe:02 2572                           /system/lib64/libappfuse.so
        77d5e61000-77d5e62000 rw-p 0000c000 fe:02 2572                           /system/lib64/libappfuse.so
        77d5e72000-77d5eb2000 rw-p 00000000 00:00 0 
        77d5ee2000-77d5eea000 r--p 00000000 fe:1c 113                            /apex/com.android.art/lib64/libziparchive.so
        77d5eea000-77d5ef5000 r-xp 00008000 fe:1c 113                            /apex/com.android.art/lib64/libziparchive.so
        77d5ef5000-77d5ef6000 r--p 00013000 fe:1c 113                            /apex/com.android.art/lib64/libziparchive.so
        77d5f3b000-77d5f3d000 r--p 00000000 fe:1c 87                             /apex/com.android.art/lib64/libartpalette.so
        77d5f3d000-77d5f3e000 r-xp 00002000 fe:1c 87                             /apex/com.android.art/lib64/libartpalette.so
        77d5f3e000-77d5f3f000 r--p 00003000 fe:1c 87                             /apex/com.android.art/lib64/libartpalette.so
        77d5f3f000-77d5f40000 rw-p 00003000 fe:1c 87                             /apex/com.android.art/lib64/libartpalette.so
        77d5f4d000-77d5f55000 r--p 00000000 fe:1c 101                            /apex/com.android.art/lib64/liblzma.so
        77d5f55000-77d5f78000 r-xp 00008000 fe:1c 101                            /apex/com.android.art/lib64/liblzma.so
        77d5f78000-77d5f79000 r--p 0002b000 fe:1c 101                            /apex/com.android.art/lib64/liblzma.so
        77d5f79000-77d5f7a000 rw-p 0002b000 fe:1c 101                            /apex/com.android.art/lib64/liblzma.so
        77d5f7a000-77d5f80000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d5f80000-77d5f81000 r--s 0012c000 fe:1c 37                             /apex/com.android.art/javalib/apache-xml.jar
        77d5f99000-77d5f9a000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d5f9a000-77d5f9b000 r--s 00168000 fe:1c 38                             /apex/com.android.art/javalib/bouncycastle.jar
        77d5f9b000-77d5f9c000 r--s 00064000 fe:1c 41                             /apex/com.android.art/javalib/okhttp.jar
        77d5fa0000-77d5fa1000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_lob]
        77d6005000-77d6020000 r--p 00000000 fe:1c 86                             /apex/com.android.art/lib64/libartbase.so
        77d6020000-77d6044000 r-xp 0001b000 fe:1c 86                             /apex/com.android.art/lib64/libartbase.so
        77d6044000-77d6046000 r--p 0003f000 fe:1c 86                             /apex/com.android.art/lib64/libartbase.so
        77d6046000-77d6047000 rw-p 00040000 fe:1c 86                             /apex/com.android.art/lib64/libartbase.so
        77d6047000-77d6048000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d6048000-77d604a000 r--s 0050b000 fe:1c 40                             /apex/com.android.art/javalib/core-oj.jar
        77d60b2000-77d60b3000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6116000-77d6120000 r--p 00000000 fe:1c 90                             /apex/com.android.art/lib64/libbacktrace.so
        77d6120000-77d613a000 r-xp 0000a000 fe:1c 90                             /apex/com.android.art/lib64/libbacktrace.so
        77d613a000-77d613d000 r--p 00024000 fe:1c 90                             /apex/com.android.art/lib64/libbacktrace.so
        77d613d000-77d613e000 rw-p 00026000 fe:1c 90                             /apex/com.android.art/lib64/libbacktrace.so
        77d613e000-77d613f000 r--s 00089000 fe:1c 39                             /apex/com.android.art/javalib/core-libart.jar
        77d6157000-77d615a000 r--p 00000000 fe:02 2526                           /system/lib64/heapprofd_client_api.so
        77d615a000-77d6162000 r-xp 00003000 fe:02 2526                           /system/lib64/heapprofd_client_api.so
        77d6162000-77d6163000 r--p 0000b000 fe:02 2526                           /system/lib64/heapprofd_client_api.so
        77d6163000-77d6164000 rw-p 0000b000 fe:02 2526                           /system/lib64/heapprofd_client_api.so
        77d6164000-77d616d000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d61a3000-77d61a4000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d61e3000-77d6203000 rw-p 00000000 00:00 0                              [anon:dalvik-large live objects]
        77d6203000-77d6204000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6204000-77d6206000 rw-p 00000000 00:00 0                              [anon:dalvik-concurrent copying sweep array free buffer]
        77d625b000-77d625d000 r--p 00000000 07:50 30                             /apex/com.android.os.statsd/lib64/libstatssocket.so
        77d625d000-77d6260000 r-xp 00002000 07:50 30                             /apex/com.android.os.statsd/lib64/libstatssocket.so
        77d6260000-77d6261000 r--p 00005000 07:50 30                             /apex/com.android.os.statsd/lib64/libstatssocket.so
        77d6261000-77d6262000 rw-p 00005000 07:50 30                             /apex/com.android.os.statsd/lib64/libstatssocket.so
        77d62bc000-77d62bd000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d62bd000-77d62be000 rw-p 00000000 00:00 0                              [anon:dalvik-indirect ref table]
        77d62ce000-77d6333000 r--p 00000000 fe:1c 41                             /apex/com.android.art/javalib/okhttp.jar
        77d6333000-77d6334000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6354000-77d6374000 r--s 00000000 00:10 154                            /dev/__properties__/u:object_r:device_config_runtime_native_prop:s0
        77d6374000-77d6394000 r--s 00000000 00:10 183                            /dev/__properties__/u:object_r:fingerprint_prop:s0
        77d6394000-77d63a0000 r--p 00000000 fe:1c 110                            /apex/com.android.art/lib64/libprofile.so
        77d63a0000-77d63b8000 r-xp 0000c000 fe:1c 110                            /apex/com.android.art/lib64/libprofile.so
        77d63b8000-77d63b9000 r--p 00024000 fe:1c 110                            /apex/com.android.art/lib64/libprofile.so
        77d63b9000-77d63ba000 rw-p 00024000 fe:1c 110                            /apex/com.android.art/lib64/libprofile.so
        77d63d5000-77d63d8000 r--p 00000000 fe:1c 103                            /apex/com.android.art/lib64/libnativehelper.so
        77d63d8000-77d63db000 r-xp 00003000 fe:1c 103                            /apex/com.android.art/lib64/libnativehelper.so
        77d63db000-77d63dc000 r--p 00006000 fe:1c 103                            /apex/com.android.art/lib64/libnativehelper.so
        77d63dc000-77d63dd000 rw-p 00006000 fe:1c 103                            /apex/com.android.art/lib64/libnativehelper.so
        77d63ee000-77d640e000 r--s 00000000 00:10 245                            /dev/__properties__/u:object_r:persist_debug_prop:s0
        77d640e000-77d640f000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d640f000-77d6410000 rw-p 00000000 00:00 0                              [anon:dalvik-indirect ref table]
        77d6410000-77d6412000 rw-p 00000000 00:00 0                              [anon:dalvik-concurrent copying sweep array free buffer]
        77d641f000-77d6420000 rw-p 00000000 00:00 0                              [anon:dalvik-indirect ref table]
        77d6428000-77d6448000 r--s 00000000 00:10 384                            /dev/__properties__/u:object_r:system_prop:s0
        77d6448000-77d6468000 r--s 00000000 00:10 179                            /dev/__properties__/u:object_r:exported_system_prop:s0
        77d6468000-77d6488000 r--s 00000000 00:10 134                            /dev/__properties__/u:object_r:dalvik_prop:s0
        77d6488000-77d64a8000 r--s 00000000 00:10 650                            /dev/__properties__/u:object_r:vold_status_prop:s0
        77d64a8000-77d64c8000 r--s 00000000 00:10 140                            /dev/__properties__/u:object_r:default_prop:s0
        77d64c8000-77d64e8000 r--s 00000000 00:10 174                            /dev/__properties__/u:object_r:exported_config_prop:s0
        77d64e8000-77d64e9000 r--p 00000000 fe:02 2717                           /system/lib64/libged_kpi.so
        77d64e9000-77d64ea000 r-xp 00001000 fe:02 2717                           /system/lib64/libged_kpi.so
        77d64ea000-77d64eb000 r--p 00002000 fe:02 2717                           /system/lib64/libged_kpi.so
        77d64ef000-77d650f000 r--s 00000000 00:10 153                            /dev/__properties__/u:object_r:device_config_runtime_native_boot_prop:s0
        77d650f000-77d652f000 r--s 00000000 00:10 133                            /dev/__properties__/u:object_r:dalvik_config_prop:s0
        77d652f000-77d6530000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6546000-77d6556000 r--p 00000000 00:00 0                              [anon:atexit handlers]
        77d6556000-77d6576000 r--s 00000000 00:10 135                            /dev/__properties__/u:object_r:dalvik_runtime_prop:s0
        77d6576000-77d6596000 r--s 00000000 00:10 416                            /dev/__properties__/u:object_r:vendor_mtk_app_prop:s0
        77d6596000-77d65b6000 r--s 00000000 00:10 215                            /dev/__properties__/u:object_r:log_tag_prop:s0
        77d65b6000-77d67b6000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
        77d67b6000-77d67b7000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d67c0000-77d67e0000 r--s 00000000 00:10 94                             /dev/__properties__/u:object_r:bq_config_prop:s0
        77d67e0000-77d6800000 r--s 00000000 00:10 642                            /dev/__properties__/u:object_r:vendor_socket_hook_prop:s0
        77d6800000-77d6820000 r--s 00000000 00:10 137                            /dev/__properties__/u:object_r:debug_prop:s0
        77d6820000-77d6840000 r--s 00000000 00:10 661                            /dev/__properties__/properties_serial
        77d6840000-77d6846000 rw-p 00000000 00:00 0                              [anon:System property context nodes]
        77d6846000-77d6867000 r--s 00000000 00:10 65                             /dev/__properties__/property_info
        77d6867000-77d6868000 ---p 00000000 00:00 0 
        77d6868000-77d686c000 rw-p 00000000 00:00 0                              [anon:stack_and_tls:main]
        77d686c000-77d686d000 ---p 00000000 00:00 0 
        77d6871000-77d6891000 r--s 00000000 00:10 195                            /dev/__properties__/u:object_r:heapprofd_prop:s0
        77d6891000-77d68b1000 r--s 00000000 00:10 209                            /dev/__properties__/u:object_r:libc_debug_prop:s0
        77d68b1000-77d68d1000 r--s 00000000 00:10 98                             /dev/__properties__/u:object_r:build_prop:s0
        77d68d1000-77d6999000 r--p 00000000 00:00 0                              [anon:linker_alloc]
        77d6999000-77d699c000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d699d000-77d69a0000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d69a2000-77d69a5000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d69a6000-77d69ab000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d69ab000-77d69b2000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d69b2000-77d69d2000 r--s 00000000 00:10 646                            /dev/__properties__/u:object_r:vndk_prop:s0
        77d69d2000-77d69d6000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d69d6000-77d69f6000 r--s 00000000 00:10 76                             /dev/__properties__/u:object_r:arm64_memtag_prop:s0
        77d69f6000-77d6a5a000 r--p 00000000 00:00 0                              [anon:linker_alloc]
        77d6a5a000-77d6a5b000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6a5b000-77d6a7b000 r--s 00000000 00:10 137                            /dev/__properties__/u:object_r:debug_prop:s0
        77d6a7b000-77d6a9b000 r--s 00000000 00:10 98                             /dev/__properties__/u:object_r:build_prop:s0
        77d6a9b000-77d6a9c000 ---p 00000000 00:00 0 
        77d6a9c000-77d6aa4000 rw-p 00000000 00:00 0 
        77d6aa4000-77d6aa5000 ---p 00000000 00:00 0 
        77d6aa5000-77d6ac5000 r--s 00000000 00:10 661                            /dev/__properties__/properties_serial
        77d6ac5000-77d6acb000 rw-p 00000000 00:00 0                              [anon:System property context nodes]
        77d6acb000-77d6aec000 r--s 00000000 00:10 65                             /dev/__properties__/property_info
        77d6aec000-77d6b50000 r--p 00000000 00:00 0                              [anon:linker_alloc]
        77d6b50000-77d6b52000 rw-p 00000000 00:00 0                              [anon:bionic_alloc_small_objects]
        77d6b52000-77d6b53000 r--p 00000000 00:00 0                              [anon:atexit handlers]
        77d6b53000-77d7b0c000 ---p 00000000 00:00 0 
        77d7b0c000-77d7b0e000 rw-p 00000000 00:00 0 
        77d7b0e000-77d7b53000 ---p 00000000 00:00 0 
        77d7b53000-77d7b54000 ---p 00000000 00:00 0 
        77d7b54000-77d7b5c000 rw-p 00000000 00:00 0                              [anon:thread signal stack]
        77d7b5c000-77d7b5d000 rw-p 00000000 00:00 0                              [anon:arc4random data]
        77d7b5f000-77d7b60000 rw-p 00000000 00:00 0                              [anon:arc4random data]
        77d7b60000-77d7b62000 r--p 00000000 00:00 0                              [vvar]
        77d7b62000-77d7b63000 r-xp 00000000 00:00 0                              [vdso]
        77d7b63000-77d7b9a000 r--p 00000000 07:68 16                             /apex/com.android.runtime/bin/linker64
        77d7b9a000-77d7c86000 r-xp 00037000 07:68 16                             /apex/com.android.runtime/bin/linker64
        77d7c86000-77d7c8e000 r--p 00123000 07:68 16                             /apex/com.android.runtime/bin/linker64
        77d7c8e000-77d7c90000 rw-p 0012a000 07:68 16                             /apex/com.android.runtime/bin/linker64
        77d7c90000-77d7c99000 rw-p 00000000 00:00 0                              [anon:.bss]
        77d7c99000-77d7c9a000 r--p 00000000 00:00 0                              [anon:.bss]
        77d7c9a000-77d7c9c000 rw-p 00000000 00:00 0                              [anon:.bss]
        7fe0355000-7fe0356000 ---p 00000000 00:00 0 
        7fe0356000-7fe0b55000 rw-p 00000000 00:00 0                              [stack]
    """.trimIndent().toByteArray()
}