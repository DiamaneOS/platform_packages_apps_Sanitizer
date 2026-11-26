#include <stdio.h>
#include <stdlib.h>

#include <vector>

#include "vm/heif_sequence.h"

using namespace decoder;

namespace {
int passed;

std::vector<uint8_t> words(std::initializer_list<uint32_t> input) {
    std::vector<uint8_t> result;
    for (uint32_t n : input) {
        result.push_back(n >> 24);
        result.push_back(n >> 16);
        result.push_back(n >> 8);
        result.push_back(n);
    }
    return result;
}

void set(std::vector<uint8_t>* bytes, size_t offset, uint32_t value) {
    for (int n = 3; n >= 0; n--) {
        (*bytes)[offset + n] = value;
        value >>= 8;
    }
}

struct Fixture {
    std::vector<uint8_t> sizes = words({0, 0, 4, 5, 7, 11, 13});
    std::vector<uint8_t> chunks = words({0, 3, 40, 80, 120});
    std::vector<uint8_t> runs = words({0, 2, 1, 2, 1, 2, 1, 1});
    std::vector<uint8_t> times = words({0, 3, 1, 0, 2, 1, 1, 30});
    std::vector<uint8_t> composition;
    uint32_t count = 4, timescale = 30, capacity = 4;
    uint64_t fileSize = 133;
    bool wide = false;
    FrameSample output[4] = {};
    bool parse() {
        auto span = [](const std::vector<uint8_t>& v) { return FrameTable{v.data(), v.size()}; };
        return frame_samples({span(sizes), span(chunks), span(runs), span(times), count, timescale, wide,
                              composition.empty() ? FrameTable{nullptr, 0} : span(composition)},
                             fileSize, 0xffffff, output, capacity);
    }
};

void check(bool result, const char* label) {
    if (!result) {
        fprintf(stderr, "FAIL %s\n", label);
        exit(1);
    }
    passed++;
}

template <class Change> void refused(const char* label, Change change) {
    Fixture fixture;
    change(fixture);
    check(!fixture.parse(), label);
}
}  // namespace

int main() {
    Fixture valid;
    check(valid.parse(), "variable sizes, changing chunk runs and timing runs");
    const uint64_t offsets[] = {40, 45, 80, 120};
    const uint32_t sizes[] = {5, 7, 11, 13}, times[] = {0, 33, 33, 1000};
    for (int i = 0; i < 4; i++) {
        check(valid.output[i].offset == offsets[i] && valid.output[i].size == sizes[i] &&
                      valid.output[i].duration == times[i], "exact sample and delay");
    }
    Fixture fixed;
    fixed.sizes = words({0, 4, 4});
    check(fixed.parse() && fixed.output[1].offset == 44 && fixed.output[3].size == 4, "fixed sample size");
    Fixture wide;
    wide.wide = true;
    wide.chunks = words({0, 3, 1, 40, 1, 80, 1, 120});
    wide.fileSize += 1ull << 32;
    check(wide.parse() && wide.output[3].offset == (1ull << 32) + 120, "64-bit chunk offsets");
    Fixture longTime;
    longTime.times = words({0, 1, 4, 0xffffffff});
    longTime.timescale = 1;
    check(longTime.parse() && longTime.output[3].duration == 0xffffff, "wide multiply and bounded delay");
    refused("zero timescale", [](Fixture& f) { f.timescale = 0; });
    refused("empty sequence", [](Fixture& f) { f.count = 0; });
    refused("frame capacity", [](Fixture& f) { f.capacity = 3; });
    refused("sample count mismatch", [](Fixture& f) { f.count = 3; });
    refused("empty encoded sample", [](Fixture& f) { set(&f.sizes, 12, 0); });
    refused("size table flag", [](Fixture& f) { set(&f.sizes, 0, 1); });
    refused("size table count", [](Fixture& f) { set(&f.sizes, 8, 0xffffffff); });
    refused("chunk count", [](Fixture& f) { set(&f.chunks, 4, 0xffffffff); });
    refused("chunk past file", [](Fixture& f) { set(&f.chunks, 16, 121); });
    refused("overflowing chunk offset", [](Fixture& f) {
        f.wide = true;
        f.chunks = words({0, 3, 0xffffffff, 0xffffffff, 0, 80, 0, 120});
    });
    refused("first chunk missing", [](Fixture& f) { set(&f.runs, 8, 2); });
    refused("duplicate run", [](Fixture& f) { set(&f.runs, 20, 1); });
    refused("run beyond chunks", [](Fixture& f) { set(&f.runs, 20, 4); });
    refused("empty chunk", [](Fixture& f) { set(&f.runs, 12, 0); });
    refused("unknown description", [](Fixture& f) { set(&f.runs, 16, 2); });
    refused("extra samples", [](Fixture& f) { set(&f.runs, 24, 2); });
    refused("missing samples", [](Fixture& f) { set(&f.runs, 12, 1); });
    refused("zero timing run", [](Fixture& f) { set(&f.times, 8, 0); });
    refused("extra timing samples", [](Fixture& f) { set(&f.times, 8, 2); });
    refused("missing timing samples", [](Fixture& f) { set(&f.times, 16, 1); });
    for (int table = 0; table < 4; table++) {
        Fixture original;
        auto select = [table](Fixture& f) -> std::vector<uint8_t>& {
            return table == 0 ? f.sizes : table == 1 ? f.chunks : table == 2 ? f.runs : f.times;
        };
        for (size_t n = 0; n < select(original).size(); n++) {
            Fixture truncated;
            select(truncated).resize(n);
            check(!truncated.parse(), "every table truncation refused");
        }
    }

    Fixture reordered;
    reordered.times = words({0, 1, 4, 1000});
    reordered.timescale = 1000;
    reordered.composition = words({0x01000000, 4, 1, 0, 1, 1000, 1, 0xfffffc18, 1, 0});
    check(reordered.parse(), "signed composition offsets");
    uint32_t order[4] = {};
    check(frame_order(reordered.output, 4, order, 4, 1000, 0xffffff, true), "presentation order");
    const uint32_t expectedOrder[] = {0, 2, 1, 3};
    for (uint32_t i = 0; i < 4; i++) {
        check(order[i] == expectedOrder[i] && reordered.output[order[i]].duration == 1000,
              "reordered timestamp and duration");
    }
    check(!frame_order(reordered.output, 4, order, 3, 1000, 0xffffff, true), "order capacity");
    check(!frame_order(reordered.output, 4, order, 4, 0, 0xffffff, true), "order timescale");
    Fixture negative;
    negative.composition = words({0x01000000, 1, 4, 0xffffffff});
    check(negative.parse() && negative.output[0].presentation == -1, "negative composition timeline");
    Fixture unsignedOffset;
    unsignedOffset.composition = words({0, 1, 4, 0xffffffff});
    check(unsignedOffset.parse() && unsignedOffset.output[0].presentation == 0xffffffffll,
          "unsigned composition offset stays positive");
    refused("composition version", [](Fixture& f) { f.composition = words({0x02000000, 1, 4, 0}); });
    refused("composition flags", [](Fixture& f) { f.composition = words({1, 1, 4, 0}); });
    refused("empty composition", [](Fixture& f) { f.composition = words({0, 0}); });
    refused("zero composition run", [](Fixture& f) { f.composition = words({0, 1, 0, 0}); });
    refused("extra composition run", [](Fixture& f) { f.composition = words({0, 1, 5, 0}); });
    refused("missing composition sample", [](Fixture& f) { f.composition = words({0, 1, 3, 0}); });
    refused("huge composition entry count", [](Fixture& f) { f.composition = words({0, 0xffffffff}); });
    for (size_t n = 1; n < reordered.composition.size(); n++) {
        Fixture truncated;
        truncated.composition = reordered.composition;
        truncated.composition.resize(n);
        check(!truncated.parse(), "every composition truncation refused");
    }
    uint32_t loops = 99;
    check(frame_loops(0, false, false, 0, &loops) && loops == 0, "unknown repetition remains infinite");
    check(frame_loops(800, true, false, 0, &loops) && loops == 1, "nonrepeating edit plays once");
    check(frame_loops(UINT64_MAX, true, true, 800, &loops) && loops == 0, "explicit infinite repeat");
    check(frame_loops(1600, true, true, 800, &loops) && loops == 2, "finite full repeat");
    check(frame_loops(1601, true, true, 800, &loops) && loops == 3, "finite partial repeat rounds up");
    check(frame_loops(1, true, true, 800, &loops) && loops == 1, "short track plays once");
    check(!frame_loops(0, true, true, 800, &loops), "zero repeating track duration refused");
    check(!frame_loops(800, true, true, 0, &loops), "zero repeating segment refused");
    check(frame_loops(UINT64_MAX - 1, true, true, 1, &loops) && loops == 65535,
          "large finite repeat remains within existing wire limit");

    // Window starts at sync samples (frame_start): stss sample numbers are 1-based.
    {
        auto start = [](std::vector<uint8_t> stss, std::vector<uint32_t> order, uint32_t want,
                        bool (*usable)(uint32_t)) {
            std::vector<uint32_t> position(order.size()), lowest(order.size());
            FrameTable sync = {stss.empty() ? nullptr : stss.data(), stss.size()};
            return frame_start(sync, order.data(), static_cast<uint32_t>(order.size()), want, position.data(),
                               lowest.data(), usable);
        };
        auto any = [](uint32_t) { return true; };
        std::vector<uint32_t> inOrder = {0, 1, 2, 3, 4, 5, 6, 7};
        check(start({}, inOrder, 6, any) == 0, "no stss: decode from the first sample");
        check(start(words({0, 3, 1, 4, 7}), inOrder, 5, any) == 3, "latest sync sample at or before the window");
        check(start(words({0, 3, 1, 4, 7}), inOrder, 6, any) == 6, "a sync sample at the window's first frame");
        check(start(words({0, 3, 1, 4, 7}), inOrder, 2, any) == 0, "before the second sync sample");
        check(start(words({0, 3, 1, 4, 7}), inOrder, 6, [](uint32_t s) { return s != 6; }) == 3,
              "an unusable sync sample (not an IDR) is passed over");
        // Decode order 0 1 2 3 4 5 6 7 presented as 0 2 1 3 5 4 6 7: sample 4 (a sync sample) is presented after
        // sample 5, which is decoded after it: starting at 4 would show 5 too late. Sample 3 is clean.
        std::vector<uint32_t> reordered = {0, 2, 1, 3, 5, 4, 6, 7};
        check(start(words({0, 2, 4, 5}), reordered, 5, any) == 3, "a sync sample with an earlier frame after it");
        check(start(words({0, 3, 1, 4, 5}), reordered, 5, any) == 3, "the clean one before it");
        check(start(words({0, 2, 4, 2}), inOrder, 6, any) == 0, "descending stss refused");
        check(start(words({0, 1, 9}), inOrder, 6, any) == 0, "stss past the samples refused");
        check(start(words({0, 2, 4}), inOrder, 6, any) == 0, "short stss refused");
    }

    printf("HEIF-SEQUENCE pass=%d fail=0\n", passed);
}
