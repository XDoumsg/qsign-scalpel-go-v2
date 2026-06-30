package  org.open.kqunidbg.unidbg.session

import com.github.unidbg.linux.android.AndroidResolver
import kotlinx.coroutines.sync.Mutex
import org.open.kqunidbg.BASE_PATH
import org.open.kqunidbg.CONFIG
import org.open.kqunidbg.unidbg.vm.AndroidVM
import java.io.File
import java.util.concurrent.TimeoutException

object PowService {
    private val vm = AndroidVM("", CONFIG.unidbg.unicorn, CONFIG.unidbg.dynarmic).also { vm ->
        val resolver = AndroidResolver(23)
        vm.memory.setLibraryResolver(resolver)
        vm.emulator.syscallHandler.addIOResolver(resolver)

        File(BASE_PATH, CONFIG.commonFiles).resolve("libpow.so").let {
            if (it.exists()) {
                vm.loadLibrary(it)
            }
        }
    }

    private val mutex = Mutex(false)

    suspend fun <T> runTask(action: (AndroidVM) -> T): T? {
        return try {
            mutex.lock()
            action(vm)
        } catch (e: TimeoutException) {
            null
        } catch (e: Exception) {
            null
        } finally {
            mutex.unlock()
        }
    }
}