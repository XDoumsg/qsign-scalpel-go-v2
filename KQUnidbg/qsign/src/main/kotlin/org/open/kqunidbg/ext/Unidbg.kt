package  org.open.kqunidbg.ext

import com.github.unidbg.Emulator
import com.github.unidbg.hook.hookzz.*
import com.github.unidbg.linux.android.dvm.BaseVM
import com.github.unidbg.linux.android.dvm.DvmObject

fun BaseVM.newInstance(className: String, arg: Any? = null): DvmObject<*> {
    return resolveClass(className).newObject(arg)
}

typealias DobbyArm64HookCallback = (context: HookZzArm64RegisterContext, info: HookEntryInfo) -> Unit

fun Emulator<*>.installDobby(offset: Long, callback: DobbyArm64HookCallback): Dobby =
    Dobby.getInstance(this).also {
        it.instrument(offset, object : InstrumentCallback<HookZzArm64RegisterContext>() {
            override fun dbiCall(p0: Emulator<*>, p1: HookZzArm64RegisterContext, p2: HookEntryInfo) = callback(p1, p2)
        })
    }

