#include "main.hpp"

pid_t pid{};


const unsigned char *atlas_input_cursor{nullptr};
size_t atlas_input_remaining{0};

bool atlas_read(void *dst, size_t size, size_t count) {
    const size_t need = size * count;
    if (need > atlas_input_remaining) {
        // Deterministic zero-fill for truncated inputs instead of leaving
        // uninitialised heap bytes in the target call.
        memset(dst, 0, need);
        atlas_input_cursor = nullptr;
        atlas_input_remaining = 0;
        return false;
    }
    memcpy(dst, atlas_input_cursor, need);
    atlas_input_cursor += need;
    atlas_input_remaining -= need;
    return true;
}

static void run_with_input(const unsigned char *data, size_t size) {
    atlas_input_cursor = data;
    atlas_input_remaining = size;
    run_one_input();
}

// LibAFL QEMU entry: the driver writes the testcase into guest memory and jumps here.
extern "C" void atlas_run_input(const unsigned char *data, size_t size) {
    run_with_input(data, size);
}

// AFL++ entry: reads the testcase from stdin.
void fuzz_one_input() {
    static unsigned char buffer[1 << 20];
    const size_t size = fread(buffer, 1, sizeof(buffer), stdin);
    run_with_input(buffer, size);
}

int main() {
    pid = getpid();
    if (getenv("ATLAS_LIBAFL") != nullptr) {
        atlas_run_input(nullptr, 0);
    } else {
        fuzz_one_input();
    }
    return 0;
}
