#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>

namespace decoder {

struct FrameTable {
    const uint8_t* bytes;
    size_t size;
};

struct FrameTables {
    FrameTable sizes, chunks, runs, times;
    uint32_t count, timescale;
    bool wideChunks;
    FrameTable composition;
    FrameTable sync;  // stss: the sync samples, absent when the track has none listed
};

struct FrameSample {
    uint64_t offset;
    uint32_t size, duration, ticks;
    int64_t presentation;
};

inline bool frame_word(FrameTable table, size_t offset, uint32_t* result) {
    if (table.bytes == nullptr || offset > table.size || table.size - offset < 4) return false;
    const uint8_t* p = table.bytes + offset;
    *result = static_cast<uint32_t>(p[0]) << 24 | static_cast<uint32_t>(p[1]) << 16 |
              static_cast<uint32_t>(p[2]) << 8 | p[3];
    return true;
}

inline bool frame_table_count(FrameTable table, size_t width, uint32_t* count) {
    uint32_t flags;
    return frame_word(table, 0, &flags) && flags == 0 && frame_word(table, 4, count) &&
           static_cast<uint64_t>(*count) * width + 8 == table.size;
}

inline bool frame_samples(const FrameTables& tables, uint64_t fileSize, uint32_t durationLimit,
                          FrameSample* samples, uint32_t capacity) {
    if (tables.count == 0 || tables.count > capacity || tables.timescale == 0) return false;
    uint32_t flags, fixedSize, count, chunks, runs, times;
    if (!frame_word(tables.sizes, 0, &flags) || flags != 0 ||
        !frame_word(tables.sizes, 4, &fixedSize) || !frame_word(tables.sizes, 8, &count) || count != tables.count ||
        (fixedSize == 0 ? 12 + static_cast<uint64_t>(count) * 4 : 12) != tables.sizes.size ||
        !frame_table_count(tables.chunks, tables.wideChunks ? 8 : 4, &chunks) || chunks == 0 || chunks > count ||
        !frame_table_count(tables.runs, 12, &runs) || runs == 0 || runs > chunks ||
        !frame_table_count(tables.times, 8, &times) || times == 0 || times > count) return false;

    uint32_t previous = 0;
    for (uint32_t run = 0; run < runs; run++) {
        uint32_t first, perChunk, description;
        if (!frame_word(tables.runs, 8 + run * 12, &first) ||
            !frame_word(tables.runs, 12 + run * 12, &perChunk) ||
            !frame_word(tables.runs, 16 + run * 12, &description) || first <= previous || first > chunks ||
            (run == 0 && first != 1) || perChunk == 0 || perChunk > count || description != 1) return false;
        previous = first;
    }
    uint32_t run = 0, index = 0;
    for (uint32_t chunk = 0; chunk < chunks; chunk++) {
        uint32_t next = 0, perChunk = 0;
        if (run + 1 < runs) {
            frame_word(tables.runs, 8 + (run + 1) * 12, &next);
            if (next == chunk + 1) run++;
        }
        frame_word(tables.runs, 12 + run * 12, &perChunk);
        if (perChunk > count - index) return false;
        uint32_t high = 0, low = 0;
        size_t at = 8 + chunk * (tables.wideChunks ? 8 : 4);
        if (tables.wideChunks) frame_word(tables.chunks, at, &high);
        frame_word(tables.chunks, at + (tables.wideChunks ? 4 : 0), &low);
        uint64_t offset = static_cast<uint64_t>(high) << 32 | low;
        for (uint32_t item = 0; item < perChunk; item++) {
            uint32_t size = fixedSize;
            if (size == 0) frame_word(tables.sizes, 12 + index * 4, &size);
            if (size == 0 || size > fileSize || offset > fileSize - size) return false;
            samples[index++] = {offset, size, 0, 0, 0};
            offset += size;
        }
    }
    if (index != count || run + 1 != runs) return false;
    index = 0;
    int64_t decodeTime = 0;
    for (uint32_t time = 0; time < times; time++) {
        uint32_t repeated = 0, ticks = 0;
        frame_word(tables.times, 8 + time * 8, &repeated);
        frame_word(tables.times, 12 + time * 8, &ticks);
        if (repeated == 0 || repeated > count - index) return false;
        uint64_t milliseconds = (static_cast<uint64_t>(ticks) * 1000 + tables.timescale / 2) / tables.timescale;
        uint32_t duration = static_cast<uint32_t>(milliseconds > durationLimit ? durationLimit : milliseconds);
        for (uint32_t item = 0; item < repeated; item++) {
            samples[index].duration = duration;
            samples[index].ticks = ticks;
            samples[index++].presentation = decodeTime;
            decodeTime += ticks;
        }
    }
    if (index != count) return false;
    if (tables.composition.bytes == nullptr) return tables.composition.size == 0;
    uint32_t version, entries;
    if (!frame_word(tables.composition, 0, &version) || (version != 0 && version != 0x01000000) ||
        !frame_word(tables.composition, 4, &entries) || entries == 0 || entries > count ||
        8 + static_cast<uint64_t>(entries) * 8 != tables.composition.size) return false;
    index = 0;
    for (uint32_t entry = 0; entry < entries; entry++) {
        uint32_t repeated = 0, offset = 0;
        frame_word(tables.composition, 8 + entry * 8, &repeated);
        frame_word(tables.composition, 12 + entry * 8, &offset);
        if (repeated == 0 || repeated > count - index) return false;
        int64_t delta = version == 0 ? static_cast<int64_t>(offset)
                                    : offset < 0x80000000u ? static_cast<int64_t>(offset)
                                                          : static_cast<int64_t>(offset) - 0x100000000ll;
        for (uint32_t item = 0; item < repeated; item++) samples[index++].presentation += delta;
    }
    return index == count;
}

inline bool frame_order(FrameSample* samples, uint32_t count, uint32_t* order, uint32_t capacity,
                        uint32_t timescale, uint32_t durationLimit, bool composition) {
    if (count == 0 || count > capacity || timescale == 0) return false;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t at = i;
        while (at > 0 && samples[order[at - 1]].presentation > samples[i].presentation) {
            order[at] = order[at - 1];
            at--;
        }
        order[at] = i;
    }
    if (composition) {
        for (uint32_t i = 0; i + 1 < count; i++) {
            uint64_t delta = static_cast<uint64_t>(samples[order[i + 1]].presentation -
                                                   samples[order[i]].presentation);
            uint64_t milliseconds = (delta * 1000 + timescale / 2) / timescale;
            samples[order[i]].duration = static_cast<uint32_t>(milliseconds > durationLimit
                                                                 ? durationLimit : milliseconds);
        }
    }
    return true;
}

// Where a window whose first frame is `want` (a presentation index) can start decoding: the latest sync sample (stss,
// 1-based sample numbers, ascending) presented at or before `want` from which decoding never presents an earlier
// frame, and which `usable` accepts (an HEVC IDR). 0 without stss or with a malformed one: decoding from the first
// sample is always right. order[p] is the sample presented at p (frame_order), position and lowest are scratch of
// count entries.
template <typename Usable>
inline uint32_t frame_start(FrameTable sync, const uint32_t* order, uint32_t count, uint32_t want, uint32_t* position,
                            uint32_t* lowest, Usable usable) {
    uint32_t flags, entries;
    if (sync.bytes == nullptr || count == 0 || !frame_word(sync, 0, &flags) || flags != 0 ||
        !frame_word(sync, 4, &entries) || 8 + static_cast<uint64_t>(entries) * 4 != sync.size) return 0;
    for (uint32_t p = 0; p < count; p++) {
        if (order[p] >= count) return 0;
        position[order[p]] = p;
    }
    // lowest[d]: the earliest presentation among the samples decoded from d on.
    lowest[count - 1] = position[count - 1];
    for (uint32_t d = count - 1; d-- > 0;) lowest[d] = std::min(position[d], lowest[d + 1]);
    uint32_t best = 0, previous = 0;
    for (uint32_t e = 0; e < entries; e++) {
        uint32_t number = 0;
        frame_word(sync, 8 + e * 4, &number);
        if (number <= previous || number > count) return 0;
        previous = number;
        const uint32_t sample = number - 1, p = position[sample];
        if (p <= want && p > best && lowest[sample] == p && usable(sample)) best = p;
    }
    return best;
}

inline bool frame_loops(uint64_t trackDuration, bool editSeen, bool repeating, uint64_t segment,
                        uint32_t* loops) {
    if (!editSeen) {
        *loops = 0;
        return true;
    }
    if (!repeating) {
        *loops = 1;
        return true;
    }
    if (segment == 0 || trackDuration == 0) return false;
    if (trackDuration == UINT64_MAX) {
        *loops = 0;
        return true;
    }
    uint64_t plays = trackDuration / segment + (trackDuration % segment != 0);
    *loops = static_cast<uint32_t>(plays > 65535 ? 65535 : plays);
    return true;
}

}  // namespace decoder
