package com.tencent.mobileqq.fe

import com.tencent.mobileqq.channel.ChannelManager
import com.tencent.mobileqq.dt.Dtn
import com.tencent.mobileqq.dt.model.FEBound
import com.tencent.mobileqq.qsec.qsecurity.QSec
import com.tencent.mobileqq.sign.QQSecuritySign
import org.open.kqunidbg.BASE_PATH
import org.open.kqunidbg.unidbg.vm.QSecVM
import java.io.File

object FEKit {
    fun init(vm: QSecVM, uin: String = "0") {
        if ("fekit" in vm.global) return
        vm.global["uin"] = uin

        if ("FEBound" !in vm.global) {
            vm.global["FEBound"] = FEBound(File(BASE_PATH,vm.envData.protocol.path).absolutePath)
        }

        QQSecuritySign.initSafeMode(vm, false)

        val context = vm.newInstance("android/content/Context", unique = true)
        Dtn.initLog(vm, vm.newInstance("com/tencent/mobileqq/fe/IFEKitLog"))
        Dtn.initContext(vm, context)

        vm.global["call"] = "initUin"
        QSec.doSomething(vm, context)
        Dtn.initUin(vm, "0")

        ChannelManager.setChannelProxy(vm, vm.newInstance("com/tencent/mobileqq/channel/ChannelProxy"))
        ChannelManager.setCmdWhiteListChangeCallback(vm, vm.newInstance("com/tencent/mobileqq/channel/ChannelProxy"))
        ChannelManager.initReport(vm, vm.envData.qua, "6.100.248") // TODO(maybe check?)
    }

    fun changeUin(vm: QSecVM, uin: String) {
        vm.global["uin"] = uin

        Dtn.initUin(vm, uin)
        QQSecuritySign.dispatchEvent(vm, "Kicked", uin)
    }
}