package  org.open.kqunidbg.unidbg.session

import com.github.unidbg.worker.Worker
import com.github.unidbg.worker.WorkerPool
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import org.apache.commons.logging.Log
import org.apache.commons.logging.LogFactory
import java.util.concurrent.BlockingQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class DynamicWorkerPool(
    val factory: (WorkerPool) -> Worker,
    private var workerCount: Int
) : WorkerPool {
    companion object {
        private val initMutex = Mutex(false)
    }
    
    private val log: Log = LogFactory.getLog(DynamicWorkerPool::class.java)
    private val workers: BlockingQueue<Worker> = LinkedBlockingQueue()

    val currentWorkerCount get() = workers.size
    private var stopped = false
    
    suspend fun init() {
        initMutex.lock()
        
        addWorker(workerCount)
        log.info("Worker pool initialized with $workerCount workers.")
        
        initMutex.unlock()
    }

    @OptIn(DelicateCoroutinesApi::class)
    fun addWorker(workerCount: Int) {
        for (i in 0 until workerCount) {
            GlobalScope.launch(Dispatchers.IO) {
                workers.offer(factory(this@DynamicWorkerPool))
                synchronized(this@DynamicWorkerPool) {
                    this@DynamicWorkerPool.workerCount++
                }
            }
        }
    }

    private fun closeWorkers(queue: BlockingQueue<Worker>) {
        var worker: Worker
        while ((queue.poll().also { worker = it }) != null) {
            worker.destroy()
        }
    }
    
    override fun close() {
        stopped = true
        closeWorkers(workers)
    }

    override fun <T : Worker> borrow(timeout: Long, unit: TimeUnit): T? {
        if (stopped) {
            return null
        }

        return try { 
            workers.poll(timeout, unit) as T
        } catch (e: InterruptedException) {
            log.warn("borrow failed", e)
            null
        }
    }

    override fun release(worker: Worker) {
        if (stopped) {
            worker.destroy()
        } else {
            check(workers.offer(worker)) { "Release worker failed." }
        }
    }
}