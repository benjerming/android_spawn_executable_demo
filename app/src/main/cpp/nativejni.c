#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOG_TAG "nativejni"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

extern char **environ;

static void log_elf_header_basic(const char *path) {
  // 读取 ELF 头的固定前 64 字节（覆盖 ELF32/ELF64 头部）
  unsigned char hdr[64];
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    LOGE("open for ELF read failed %s errno=%d (%s)", path, errno,
         strerror(errno));
    return;
  }
  ssize_t n = read(fd, hdr, sizeof(hdr));
  close(fd);
  if (n < 20) {
    LOGE("read ELF header too short: %zd", n);
    return;
  }
  if (!(hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F')) {
    LOGE("not an ELF file: %s", path);
    return;
  }
  int elfclass = hdr[4]; // 1=ELF32, 2=ELF64
  int data = hdr[5];     // 1=LE, 2=BE
  // e_machine 在 ELF32/64 均位于偏移 18-19 (小端)
  int e_machine = hdr[18] | (hdr[19] << 8);
  LOGI("ELF header: class=%d data=%d e_machine=%d", elfclass, data, e_machine);
}

static void log_elf_interpreter(const char *path) {
  unsigned char e_ident[16];
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    LOGE("open for PT_INTERP failed %s errno=%d (%s)", path, errno,
         strerror(errno));
    return;
  }
  if (read(fd, e_ident, sizeof(e_ident)) != sizeof(e_ident)) {
    LOGE("read e_ident failed for %s", path);
    close(fd);
    return;
  }
  if (!(e_ident[0] == 0x7f && e_ident[1] == 'E' && e_ident[2] == 'L' &&
        e_ident[3] == 'F')) {
    LOGE("not an ELF file: %s", path);
    close(fd);
    return;
  }
  int elfclass = e_ident[4];
  int is_le = (e_ident[5] == 1);

  if (elfclass == 1) {
    // ELF32 header
    unsigned char hdr32[52 - 16];
    if (read(fd, hdr32, sizeof(hdr32)) != (ssize_t)sizeof(hdr32)) {
      close(fd);
      return;
    }
    // Offsets in ELF32 header
    uint32_t e_phoff = *(uint32_t *)&hdr32[24 - 16];
    uint16_t e_phentsize = *(uint16_t *)&hdr32[42 - 16];
    uint16_t e_phnum = *(uint16_t *)&hdr32[44 - 16];
    if (!is_le) { // unlikely on Android
                  // skip BE handling for brevity
    }
    // Read program headers
    if (lseek(fd, (off_t)e_phoff, SEEK_SET) == (off_t)-1) {
      close(fd);
      return;
    }
    for (uint16_t i = 0; i < e_phnum; ++i) {
      unsigned char ph[32];
      if (read(fd, ph, sizeof(ph)) != (ssize_t)sizeof(ph))
        break;
      uint32_t p_type = *(uint32_t *)&ph[0];
      if (p_type == 3) { // PT_INTERP
        uint32_t p_offset = *(uint32_t *)&ph[4];
        uint32_t p_filesz = *(uint32_t *)&ph[16];
        if (p_filesz > 0 && p_filesz < 256) {
          char interp[256];
          if (lseek(fd, (off_t)p_offset, SEEK_SET) != (off_t)-1) {
            ssize_t n = read(fd, interp, p_filesz);
            if (n > 0) {
              interp[(n < 255) ? n : 255] = '\0';
              LOGI("PT_INTERP: %s", interp);
            }
          }
        }
        break;
      }
    }
  } else if (elfclass == 2) {
    // ELF64 header
    unsigned char hdr64[64 - 16];
    if (read(fd, hdr64, sizeof(hdr64)) != (ssize_t)sizeof(hdr64)) {
      close(fd);
      return;
    }
    uint64_t e_phoff = *(uint64_t *)&hdr64[32 - 16];
    uint16_t e_phentsize = *(uint16_t *)&hdr64[54 - 16];
    uint16_t e_phnum = *(uint16_t *)&hdr64[56 - 16];
    if (!is_le) { /* skip BE */
    }
    if (lseek(fd, (off_t)e_phoff, SEEK_SET) == (off_t)-1) {
      close(fd);
      return;
    }
    for (uint16_t i = 0; i < e_phnum; ++i) {
      unsigned char ph[56];
      if (read(fd, ph, sizeof(ph)) != (ssize_t)sizeof(ph))
        break;
      uint32_t p_type = *(uint32_t *)&ph[0];
      if (p_type == 3) { // PT_INTERP
        uint64_t p_offset = *(uint64_t *)&ph[8];
        uint64_t p_filesz = *(uint64_t *)&ph[32];
        if (p_filesz > 0 && p_filesz < 512) {
          char interp[512];
          if (lseek(fd, (off_t)p_offset, SEEK_SET) != (off_t)-1) {
            ssize_t n = read(fd, interp, (size_t)p_filesz);
            if (n > 0) {
              interp[(n < 511) ? n : 511] = '\0';
              LOGI("PT_INTERP: %s", interp);
            }
          }
        }
        break;
      }
    }
  }

  close(fd);
}

static char *get_elf_interpreter(const char *path) {
  unsigned char e_ident[16];
  int fd = open(path, O_RDONLY);
  if (fd < 0)
    return NULL;
  if (read(fd, e_ident, sizeof(e_ident)) != (ssize_t)sizeof(e_ident)) {
    LOGE("read e_ident failed for %s", path);
    close(fd);
    return NULL;
  }
  if (!(e_ident[0] == 0x7f && e_ident[1] == 'E' && e_ident[2] == 'L' &&
        e_ident[3] == 'F')) {
    LOGE("not an ELF file: %s", path);
    close(fd);
    return NULL;
  }
  const int elfclass = e_ident[4]; // 1=ELF32, 2=ELF64
  const int is_le = (e_ident[5] == 1);

  if (elfclass == 1) {
    // ----- ELF32 -----
    unsigned char hdr32[52 - 16];
    if (read(fd, hdr32, sizeof(hdr32)) != (ssize_t)sizeof(hdr32)) {
      LOGE("read hdr32 failed for %s", path);
      close(fd);
      return NULL;
    }
    uint32_t e_phoff = 0;
    uint16_t e_phentsize = 0;
    uint16_t e_phnum = 0;
    memcpy(&e_phoff, &hdr32[28 - 16], sizeof(uint32_t));
    memcpy(&e_phentsize, &hdr32[42 - 16], sizeof(uint16_t));
    memcpy(&e_phnum, &hdr32[44 - 16], sizeof(uint16_t));
    (void)is_le; // Android 为小端，省略大小端转换
    if (e_phoff == 0 || e_phnum == 0 || e_phentsize == 0) {
      LOGE("invalid ELF32 header for %s", path);
      close(fd);
      return NULL;
    }

    if (lseek(fd, (off_t)e_phoff, SEEK_SET) == (off_t)-1) {
      close(fd);
      return NULL;
    }
    const size_t need = 32; // Elf32_Phdr 标准大小
    if (e_phentsize < need || e_phentsize > 4096) {
      LOGE("invalid ELF32 program header size for %s", path);
      close(fd);
      return NULL;
    }

    unsigned char *ph = (unsigned char *)malloc(e_phentsize);
    if (!ph) {
      LOGE("malloc failed for %s", path);
      close(fd);
      return NULL;
    }
    for (uint16_t i = 0; i < e_phnum; ++i) {
      if (read(fd, ph, e_phentsize) != (ssize_t)e_phentsize)
        break;
      uint32_t p_type = 0;
      memcpy(&p_type, &ph[0], sizeof(uint32_t));
      if (p_type == 3) { // PT_INTERP
        uint32_t p_offset = 0, p_filesz = 0;
        memcpy(&p_offset, &ph[4], sizeof(uint32_t));
        memcpy(&p_filesz, &ph[16], sizeof(uint32_t));
        if (p_filesz > 0 && p_filesz < 4096) {
          char *interp = (char *)malloc((size_t)p_filesz + 1);
          if (!interp) {
            LOGE("malloc failed for interp in %s", path);
            free(ph);
            close(fd);
            return NULL;
          }
          if (lseek(fd, (off_t)p_offset, SEEK_SET) != (off_t)-1) {
            ssize_t n = read(fd, interp, (size_t)p_filesz);
            if (n > 0) {
              interp[(n < (ssize_t)p_filesz) ? (size_t)n : (size_t)p_filesz] =
                  '\0';
              free(ph);
              close(fd);
              return interp;
            }
          }
          free(interp);
        }
        break;
      }
    }
    free(ph);
  } else if (elfclass == 2) {
    // ----- ELF64 -----
    unsigned char hdr64[64 - 16];
    if (read(fd, hdr64, sizeof(hdr64)) != (ssize_t)sizeof(hdr64)) {
      LOGE("read hdr64 failed for %s", path);
      close(fd);
      return NULL;
    }
    uint64_t e_phoff = 0;
    uint16_t e_phentsize = 0;
    uint16_t e_phnum = 0;
    memcpy(&e_phoff, &hdr64[32 - 16], sizeof(uint64_t));
    memcpy(&e_phentsize, &hdr64[54 - 16], sizeof(uint16_t));
    memcpy(&e_phnum, &hdr64[56 - 16], sizeof(uint16_t));
    if (e_phoff == 0 || e_phnum == 0 || e_phentsize == 0) {
      LOGE("invalid ELF64 header for %s", path);
      close(fd);
      return NULL;
    }

    if (lseek(fd, (off_t)e_phoff, SEEK_SET) == (off_t)-1) {
      LOGE("lseek failed for %s", path);
      close(fd);
      return NULL;
    }
    const size_t need = 56; // Elf64_Phdr 标准大小
    if (e_phentsize < need || e_phentsize > 8192) {
      LOGE("invalid ELF64 program header size for %s", path);
      close(fd);
      return NULL;
    }

    unsigned char *ph = (unsigned char *)malloc(e_phentsize);
    if (!ph) {
      LOGE("malloc failed for %s", path);
      close(fd);
      return NULL;
    }
    for (uint16_t i = 0; i < e_phnum; ++i) {
      if (read(fd, ph, e_phentsize) != (ssize_t)e_phentsize)
        break;
      uint32_t p_type = 0;
      memcpy(&p_type, &ph[0], sizeof(uint32_t));
      if (p_type == 3) { // PT_INTERP
        uint64_t p_offset = 0, p_filesz = 0;
        memcpy(&p_offset, &ph[8], sizeof(uint64_t));
        memcpy(&p_filesz, &ph[32], sizeof(uint64_t));
        if (p_filesz > 0 && p_filesz < (1u << 20)) {
          char *interp = (char *)malloc((size_t)p_filesz + 1);
          if (!interp) {
            LOGE("malloc failed for interp in %s", path);
            free(ph);
            close(fd);
            return NULL;
          }
          if (lseek(fd, (off_t)p_offset, SEEK_SET) != (off_t)-1) {
            ssize_t n = read(fd, interp, (size_t)p_filesz);
            if (n > 0) {
              interp[(n < (ssize_t)p_filesz) ? (size_t)n : (size_t)p_filesz] =
                  '\0';
              free(ph);
              close(fd);
              return interp;
            }
          }
          free(interp);
        }
        break;
      }
    }
    free(ph);
  }
  close(fd);
  return NULL;
}

static char **build_env_with_ld_library_path(const char *lib_dir) {
  size_t count = 0;
  for (char **p = environ; p && *p; ++p) {
    count++;
  }

  int ld_index = -1;
  const char *old_ld_val = NULL;
  for (size_t i = 0; i < count; ++i) {
    const char *e = environ[i];
    if (e && strncmp(e, "LD_LIBRARY_PATH=", 16) == 0) {
      ld_index = (int)i;
      old_ld_val = e + 16;
      break;
    }
  }

  size_t new_count = count + (ld_index == -1 ? 1 : 0);
  char **envp = (char **)calloc(new_count + 1, sizeof(char *));
  if (!envp)
    return NULL;

  for (size_t i = 0; i < count; ++i) {
    if ((int)i == ld_index)
      continue; // skip old LD_LIBRARY_PATH
    if (environ[i])
      envp[i] = strdup(environ[i]);
  }

  const char *sep = (old_ld_val && old_ld_val[0] != '\0') ? ":" : "";
  size_t cap = strlen("LD_LIBRARY_PATH=") + strlen(lib_dir) + strlen(sep) +
               (old_ld_val ? strlen(old_ld_val) : 0) + 1;
  char *ld = (char *)malloc(cap);
  if (!ld) {
    for (size_t i = 0; i < new_count; ++i)
      free(envp[i]);
    free(envp);
    return NULL;
  }
  strcpy(ld, "LD_LIBRARY_PATH=");
  strcat(ld, lib_dir);
  if (old_ld_val && old_ld_val[0] != '\0') {
    strcat(ld, ":");
    strcat(ld, old_ld_val);
  }

  if (ld_index == -1) {
    envp[count] = ld; // append
  } else {
    envp[ld_index] = ld; // replace at same slot
  }

  envp[new_count] = NULL;
  return envp;
}

static void free_envp(char **envp) {
  if (!envp)
    return;
  for (char **p = envp; *p; ++p)
    free(*p);
  free(envp);
}

JNIEXPORT jint JNICALL
Java_assassin_assassin_androidnativedemo_MainActivity_runNative(
    JNIEnv *env, jobject thiz, jstring j_exec_path, jstring j_lib_dir) {
  (void)thiz;

  const char *exec_path = (*env)->GetStringUTFChars(env, j_exec_path, NULL);
  const char *lib_dir = (*env)->GetStringUTFChars(env, j_lib_dir, NULL);
  if (!exec_path || !lib_dir) {
    if (exec_path)
      (*env)->ReleaseStringUTFChars(env, j_exec_path, exec_path);
    if (lib_dir)
      (*env)->ReleaseStringUTFChars(env, j_lib_dir, lib_dir);
    return -1;
  }

  // Ensure executable permission on the binary
  chmod(exec_path, 0755);

  // 简单的可执行性与存在性检查
  struct stat st;
  if (stat(exec_path, &st) != 0) {
    LOGE("stat failed for %s errno=%d (%s)", exec_path, errno, strerror(errno));
  } else {
    LOGI("exec candidate %s size=%lld mode=%o", exec_path,
         (long long)st.st_size, (unsigned int)st.st_mode);
  }
  log_elf_header_basic(exec_path);
  log_elf_interpreter(exec_path);

  pid_t pid = 0;
  char *argv[] = {(char *)exec_path, NULL};

  posix_spawnattr_t attr;
  posix_spawn_file_actions_t actions;
  posix_spawnattr_init(&attr);
  posix_spawn_file_actions_init(&actions);

  // 建立用于捕获子进程 stderr 的管道
  int pipefd[2] = {-1, -1};
  if (pipe(pipefd) == 0) {
    // 将子进程的 STDERR 重定向到管道写端
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    // 子进程不需要管道读端
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
  } else {
    LOGE("pipe failed errno=%d (%s)", errno, strerror(errno));
  }

  char **envp = build_env_with_ld_library_path(lib_dir);
  if (!envp) {
    LOGE("Failed to build envp");
    (*env)->ReleaseStringUTFChars(env, j_exec_path, exec_path);
    (*env)->ReleaseStringUTFChars(env, j_lib_dir, lib_dir);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    return -2;
  }

  // 优先通过 ELF 的解释器启动，兼容部分机型直接 exec 返回 127 的情况
  char *interp_for_primary = get_elf_interpreter(exec_path);
  int spawn_rc = 0;
  if (interp_for_primary && interp_for_primary[0]) {
    LOGI("posix_spawn via interpreter=%s, exec_path=%s", interp_for_primary,
         exec_path);
    char *argv_interp[] = {interp_for_primary, (char *)exec_path, NULL};
    spawn_rc = posix_spawn(&pid, interp_for_primary, &actions, &attr,
                           argv_interp, envp);
  } else {
    LOGI("posix_spawn exec_path=%s", exec_path);
    spawn_rc = posix_spawn(&pid, exec_path, &actions, &attr, argv, envp);
  }
  posix_spawn_file_actions_destroy(&actions);
  posix_spawnattr_destroy(&attr);

  if (spawn_rc != 0) {
    LOGE("posix_spawn failed rc=%d errno=%d (%s)", spawn_rc, errno,
         strerror(errno));
    free_envp(envp);
    free(interp_for_primary);
    if (pipefd[0] != -1)
      close(pipefd[0]);
    if (pipefd[1] != -1)
      close(pipefd[1]);
    (*env)->ReleaseStringUTFChars(env, j_exec_path, exec_path);
    (*env)->ReleaseStringUTFChars(env, j_lib_dir, lib_dir);
    return -3;
  }

  // 父进程关闭写端，只读 stderr
  if (pipefd[1] != -1)
    close(pipefd[1]);

  int status = 0;
  if (waitpid(pid, &status, 0) == -1) {
    LOGE("waitpid failed errno=%d (%s)", errno, strerror(errno));
    free_envp(envp);
    if (pipefd[0] != -1)
      close(pipefd[0]);
    (*env)->ReleaseStringUTFChars(env, j_exec_path, exec_path);
    (*env)->ReleaseStringUTFChars(env, j_lib_dir, lib_dir);
    return -4;
  }

  // 读取并转发子进程的 stderr 内容（若有）
  if (pipefd[0] != -1) {
    char buf[1024];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf) - 1)) > 0) {
      buf[n] = '\0';
      LOGE("child stderr: %s", buf);
    }
    close(pipefd[0]);
  }

  int ret_code = -5;
  if (WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    LOGI("child exited with code %d", code);
    ret_code = code;
  } else if (WIFSIGNALED(status)) {
    int sig = WTERMSIG(status);
    LOGE("child killed by signal %d", sig);
    ret_code = -100 - sig;
  }

  // 若直接执行返回 127，尝试通过 PT_INTERP 作为解释器启动一次
  if (ret_code == 127) {
    char *interp = get_elf_interpreter(exec_path);
    if (interp && interp[0]) {
      LOGI("retry via interpreter: %s", interp);
      posix_spawnattr_t attr2;
      posix_spawn_file_actions_t actions2;
      posix_spawnattr_init(&attr2);
      posix_spawn_file_actions_init(&actions2);
      int pipe2[2] = {-1, -1};
      if (pipe(pipe2) == 0) {
        posix_spawn_file_actions_adddup2(&actions2, pipe2[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions2, pipe2[0]);
      }
      pid_t pid2 = 0;
      char *argv2[] = {interp, (char *)exec_path, NULL};
      int rc2 = posix_spawn(&pid2, interp, &actions2, &attr2, argv2, NULL);
      posix_spawn_file_actions_destroy(&actions2);
      posix_spawnattr_destroy(&attr2);
      if (rc2 != 0) {
        LOGE("spawn via interp failed rc=%d errno=%d (%s)", rc2, errno,
             strerror(errno));
        if (pipe2[0] != -1)
          close(pipe2[0]);
        if (pipe2[1] != -1)
          close(pipe2[1]);
      } else {
        if (pipe2[1] != -1)
          close(pipe2[1]);
        int st2 = 0;
        if (waitpid(pid2, &st2, 0) == -1) {
          LOGE("waitpid2 failed errno=%d (%s)", errno, strerror(errno));
        }
        if (pipe2[0] != -1) {
          char b2[1024];
          ssize_t m;
          while ((m = read(pipe2[0], b2, sizeof(b2) - 1)) > 0) {
            b2[m] = '\0';
            LOGE("child2 stderr: %s", b2);
          }
          close(pipe2[0]);
        }
        if (WIFEXITED(st2)) {
          ret_code = WEXITSTATUS(st2);
          LOGI("child2 exited code %d", ret_code);
        } else if (WIFSIGNALED(st2)) {
          int sig2 = WTERMSIG(st2);
          ret_code = -100 - sig2;
          LOGE("child2 killed by signal %d", sig2);
        }
      }
    }
    if (interp)
      free(interp);
  }

  free_envp(envp);
  (*env)->ReleaseStringUTFChars(env, j_exec_path, exec_path);
  (*env)->ReleaseStringUTFChars(env, j_lib_dir, lib_dir);

  return ret_code;
}
