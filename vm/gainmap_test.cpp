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

// The gain map's XMP reading (gainmap.cpp, its own functions included here), built with AddressSanitizer: each XMP
// sits in an allocation of exactly its size, so a read past it ends the test.

#include "gainmap.cpp"

#include <stdio.h>

#include <memory>

namespace {

int gFailed = 0;

void expect(const char* what, const char* xmp, size_t n, const char* key, int want) {
    std::unique_ptr<char[]> x(new char[n]);
    memcpy(x.get(), xmp, n);
    float v[3];
    int got = decoder::xmp_values(x.get(), n, key, v);
    printf("%s %s: %d values\n", got == want ? "PASS" : "FAIL", what, got);
    if (got != want) gFailed++;
}

void expect(const char* what, const char* xmp, const char* key, int want) {
    expect(what, xmp, strlen(xmp), key, want);
}

}  // namespace

int main() {
    expect("one value", "<hdrgm:GainMapMax>2.5</hdrgm:GainMapMax>", "GainMapMax", 1);
    expect("an attribute", " hdrgm:Gamma=\"1\"", "Gamma", 1);
    expect("three values", "<hdrgm:GainMapMax><rdf:Seq><rdf:li>1</rdf:li><rdf:li>2</rdf:li><rdf:li>3</rdf:li>",
           "GainMapMax", 3);
    // A sequence that the XMP's end cuts short, at every length.
    const char seq[] = "<hdrgm:GainMapMax><rdf:Seq><rdf:li>1</rdf:li></rdf:Seq>";
    for (size_t cut = strlen("<hdrgm:GainMapMax><rdf:Seq>"); cut <= strlen(seq); cut++) {
        char what[64];
        snprintf(what, sizeof(what), "a sequence cut at %zu", cut);
        expect(what, seq, cut, "GainMapMax", 0);
    }
    expect("a sequence with filler at the end", "<hdrgm:GainMapMax><rdf:Seq><rdf:li>1</rdf:li>123456789",
           "GainMapMax", 0);
    printf("DONE failed=%d\n", gFailed);
    return gFailed == 0 ? 0 : 1;
}
