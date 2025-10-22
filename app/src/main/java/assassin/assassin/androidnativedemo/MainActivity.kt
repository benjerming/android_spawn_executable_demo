package assassin.assassin.androidnativedemo

import android.annotation.SuppressLint
import androidx.appcompat.app.AppCompatActivity
import android.os.Bundle
import android.os.Build
import android.widget.TextView
import assassin.assassin.androidnativedemo.databinding.ActivityMainBinding
import java.io.File
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    @SuppressLint("SetTextI18n")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Example of a call to a native method
        binding.tvText.text = ""

        // Extract all assets into the app's private files directory on startup
        extractAllAssetsToFilesDir(overwrite = true)

        binding.pbExecuteNativeexe.setOnClickListener {
            val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
            val execPath = File(filesDir, "$abi/nativeexe").absolutePath
            val libDir = File(filesDir, abi).absolutePath

            binding.pbExecuteNativeexe.isEnabled = false
            binding.tvText.text = "${binding.tvText.text}\nRunning $execPath..."
            Thread {
                val code = runNative(execPath, libDir)
                runOnUiThread {
                    binding.tvText.text = "${binding.tvText.text}\nExit code: $code"
                    binding.pbExecuteNativeexe.isEnabled = true
                }
            }.start()
        }
        binding.pbExecuteNodepexe.setOnClickListener {
            val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
            val execPath = File(filesDir, "$abi/nodepexe").absolutePath
            val libDir = File(filesDir, abi).absolutePath

            binding.pbExecuteNodepexe.isEnabled = false
            binding.tvText.text = "${binding.tvText.text}\nRunning $execPath..."
            Thread {
                val code = runNative(execPath, libDir)
                runOnUiThread {
                    binding.tvText.text = "${binding.tvText.text}\nExit code: $code"
                    binding.pbExecuteNodepexe.isEnabled = true
                }
            }.start()
        }
    }

    /**
     * A native method that is implemented by the 'androidnativedemo' native library,
     * which is packaged with this application.
     */

    companion object {
        init {
            System.loadLibrary("nativejni")
        }
    }

    external fun runNative(execPath: String, libDir: String): Int

    @SuppressLint("SetTextI18n")
    private fun extractAllAssetsToFilesDir(overwrite: Boolean = true) {
        // 禁用点击按钮
		binding.pbExecuteNativeexe.isEnabled = false
        binding.tvText.text = "Extracting assets..."
        Thread {
			copyAssetsRecursively(assetPath = "", destRoot = filesDir, overwrite = overwrite)
			runOnUiThread {
				binding.pbExecuteNativeexe.isEnabled = true
                binding.tvText.text = "Assets extracted!"
			}
        }.start()
    }

    private fun copyAssetsRecursively(assetPath: String, destRoot: File, overwrite: Boolean) {
        val children = assets.list(assetPath) ?: emptyArray()
        if (children.isEmpty()) {
            // Treat as a file
            if (assetPath.isNotEmpty()) {
                val destFile = File(destRoot, assetPath)
                copyAssetFile(assetPath, destFile, overwrite)
            }
            return
        }

        // Ensure directory exists in destination
        if (assetPath.isNotEmpty()) {
            val dir = File(destRoot, assetPath)
            if (!dir.exists()) dir.mkdirs()
        }

        for (child in children) {
            val childPath = if (assetPath.isEmpty()) child else "$assetPath/$child"
            copyAssetsRecursively(childPath, destRoot, overwrite)
        }
    }

    private fun copyAssetFile(assetPath: String, destFile: File, overwrite: Boolean) {
        if (destFile.exists() && !overwrite) return
        destFile.parentFile?.mkdirs()
        assets.open(assetPath).use { input ->
            FileOutputStream(destFile).use { output ->
                input.copyTo(output)
            }
        }
    }
}