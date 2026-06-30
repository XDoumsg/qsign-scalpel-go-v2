package com.tencent.mobileqq.channel

import com.github.unidbg.linux.android.dvm.DvmObject
import org.open.kqunidbg.unidbg.vm.QSecVM


object ChannelManager {
    fun setCmdWhiteListChangeCallback(vm: QSecVM, proxy: DvmObject<*>) {
        vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true)
            .callJniMethod(
                vm.emulator,
                "setCmdWhiteListChangeCallback(Lcom/tencent/mobileqq/fe/CmdWhiteListChangeCallback;)V",
                proxy
            )
    }

    fun setChannelProxy(vm: QSecVM, proxy: DvmObject<*>) {
        vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true)
            .callJniMethod(vm.emulator, "setChannelProxy(Lcom/tencent/mobileqq/channel/ChannelProxy;)V", proxy)
    }

    fun initReport(
        vm: QSecVM,
        qua: String,
        version: String,
        androidOs: String = "12",
        brand: String = "Redmi",
        model: String = "23013RK75C",
        qimei36: String = vm.global["qimei36"] as? String ?: "",
        guid: String = vm.global["guid"] as? String ?: "",
    ) {
        runCatching {
            vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true)
                .callJniMethod(
                    vm.emulator,
                    "initReport(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                    qua,
                    version,
                    androidOs,
                    brand + model,
                    qimei36,
                    guid
                )
        }.onFailure {
            vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true)
                .callJniMethod(
                    vm.emulator,
                    "initReport(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                    qua,
                    version,
                    androidOs,
                    brand + model
                )
        }
    }

    fun onNativeReceive(vm: QSecVM, cmd: String, data: ByteArray, callbackId: Long) {
        runCatching {
            vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true)
                .callJniMethod(vm.emulator, "onNativeReceive(Ljava/lang/String;[BZJ)V", cmd, data, true, callbackId)
        }.onFailure {
            vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", unique = true).callJniMethod(
                vm.emulator,
                "onNativeReceive(Ljava/lang/String;[BZIJ)V",
                cmd,
                data,
                true,
                1000,
                callbackId
            )
        }
    }

    fun getCmdWhiteList(vm: QSecVM): ArrayList<String> {
        val channelManager: DvmObject<*> = vm.newInstance("com/tencent/mobileqq/channel/ChannelManager", true)
        val result = channelManager.callJniMethodObject<DvmObject<ArrayList<String>>>(
            vm.emulator,
            "getCmdWhiteList()Ljava/util/ArrayList;"
        )
        return result.value
    }
}