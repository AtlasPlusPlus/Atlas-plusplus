#pragma once
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <jni.h>
#include <unistd.h>

#include "property_compat.hpp"

extern JNIEnv *env;
extern const char APK_PATH[];
extern const char LIB_PATH[];
extern pid_t pid;

// Input contract shared by the AFL++ (stdin) and the LibAFL QEMU (memory) drivers.
// Short reads are zero-filled deterministically (see atlas_read in main.cpp).
extern const unsigned char *atlas_input_cursor;
extern size_t atlas_input_remaining;

bool atlas_read(void *dst, size_t size, size_t count);
void run_one_input();
void fuzz_one_input();
extern "C" void atlas_run_input(const unsigned char *data, size_t size);
