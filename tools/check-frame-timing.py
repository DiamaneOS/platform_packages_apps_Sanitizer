#!/usr/bin/env python3
"""Exercise the guest's encoded frame delays without a codec or Android runtime."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
body = re.search(r'uint32_t frame_millis\(uint64_t ms\) \{[^}]*\}',
                 (root / 'vm/decoder_vm.cpp').read_text()).group(0)
constant = re.search(r'constexpr uint32_t kMaxFrameMillis = [^;]+;',
                     (root / 'vm/proto.h').read_text()).group(0)
values = [0, 1, 10, 11, 19, 20, 40, 100, 65535, 65536, 655350, 0xffffff]
checks = ''.join('check(' + str(n) + ', ' + str(n) + ');\n' for n in values)
program = '''#include <algorithm>
#include <cstdint>
#include <cstdio>
''' + constant + '\n' + body + '''
int passed, failed;
void check(uint64_t raw, uint32_t expected) {
    uint32_t actual = frame_millis(raw);
    if (actual == expected) passed++;
    else {failed++; std::printf("FAIL encoded delay %llu expected %u got %u\\n", static_cast<unsigned long long>(raw), expected, actual);}
}
int main() {
''' + checks + '''
check(UINT64_MAX, 0xffffff);
std::printf("FRAME-TIMING pass=%d fail=%d\\n", passed, failed);
return failed != 0;
}
'''
with tempfile.TemporaryDirectory(prefix='frame-timing-') as directory:
    source = Path(directory) / 'timing.cpp'
    executable = Path(directory) / 'timing'
    source.write_text(program)
    subprocess.run([os.environ.get('CXX', 'clang++'), '-std=c++17', '-Wall', '-Wextra',
                    '-Werror', str(source), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
