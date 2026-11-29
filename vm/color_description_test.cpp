/*
 * Copyright (C) 2026 DiamaneOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// The colour description rule (color_description.h): a matrix android.graphics.ColorSpace.Rgb cannot build, because it
// divides by zero, is no description, and every real profile's matrix is one. The same matrices are in
// CustomColourReplyChecks, which runs the rule's Java copy (DecodeChecks.isColorDescription).

#include "color_description.h"

#include <stdio.h>

namespace {

int gFailed = 0;

void expect(const char* what, const float (&matrix)[9], bool want) {
    float p[16] = {};
    for (int i = 0; i < 9; ++i) p[i] = matrix[i];
    const float transfer[7] = {1, 0, 0, 0, 0, 0, 2.2f};
    for (int i = 0; i < 7; ++i) p[9 + i] = transfer[i];
    if (decoder::color_description_ok(p) != want) {
        printf("FAIL %s: wanted %d\n", what, want);
        gFailed++;
    }
}

}  // namespace

int main() {
    expect("two primaries of one X:Y ratio", {1, 1, 0, 2, 2, 1, 0, 1, 1}, false);
    expect("a primary on the x axis", {1, 0, 0, 0, 1, 0, 0.1f, 0, 1}, false);
    expect("a white point of no light", {0.5f, 0.5f, 0, 0.5f, 0.5f, 0, -1, -1, 0.1f}, false);
    expect("a matrix of one column", {0.1f, 0.2f, 0.3f, 0.1f, 0.2f, 0.3f, 0.1f, 0.2f, 0.31f}, false);
    expect("a matrix too small to divide", {1e-30f, 2e-30f, 3e-30f, 0.4f, 0.5f, 0.6f, 0.7f, 0.8f, 0.9f}, false);
    expect("sRGB at D50", {0.4360747f, 0.2225045f, 0.0139322f, 0.3850649f, 0.7168786f, 0.0971045f, 0.1430804f,
                           0.0606169f, 0.7141733f}, true);
    expect("ProPhoto", {0.7977f, 0.2880f, 0, 0.1352f, 0.7119f, 0, 0.0313f, 0.0001f, 0.8249f}, true);
    expect("BT.2020", {0.6734f, 0.2790f, -0.0019f, 0.1656f, 0.6753f, 0.0300f, 0.1251f, 0.0456f, 0.7969f}, true);
    expect("a white point that is not D50", {0.67224f, 0.31111f, 0.01947f, 0.20528f, 0.62567f, 0.06087f, 0.14919f,
                                              0.06322f, 0.74457f}, true);
    printf("COLOR-DESCRIPTION failed=%d\n", gFailed);
    return gFailed == 0 ? 0 : 1;
}
