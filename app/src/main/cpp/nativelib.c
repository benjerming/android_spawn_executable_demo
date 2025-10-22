#include "nativelib.h"

#include <stdio.h>

#ifdef ANDROID

#include <android/log.h>
#define LOG_TAG "nativelib"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

void print_hello_world() {
  fprintf(stdout, "%s %s in stdout!", "Hello", "World");
  fprintf(stderr, "%s %s in stderr!", "Hello", "World");
  LOGI("%s %s in logcat!", "Hello", "World");
}

#else

void print_hello_world() {
  fprintf(stdout, "%s %s in stdout!", "Hello", "World");
  fprintf(stderr, "%s %s in stderr!", "Hello", "World");
}

#endif
