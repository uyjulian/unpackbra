#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

import sys
import os
import struct
import zlib

# syntax: python3 /path/to/unpackbra.py /path/to/assets.bra /path/to/destination/directory
# Destination directory will be created if it does not already exist.
# If it is omitted, it will append __ to input file instead.

with open(sys.argv[1], "rb") as f:
    pka_header, = struct.unpack("<I", f.read(4))
    if pka_header != 0x00414450:
        raise Exception("This isn't a bra file")
    compression_type, file_entry_offset, file_entry_count = struct.unpack("<III", f.read(4 * 3))
    f.seek(file_entry_offset)
    file_entries = []
    for _ in range(file_entry_count):
        timestamp, crc32_checksum, compressed_size, uncompressed_size, name_len, unk2, data_offset = struct.unpack("<IIIIHHI", f.read((4*4)+(2*2)+(4)))
        xname = f.read(name_len)
        null_ind = xname.find(b"\x00")
        if null_ind != -1:
            xname = xname[:null_ind]
        xname = xname.replace(b"\\", b"/").decode("ASCII", errors="replace")
        file_entries.append([xname, timestamp, compressed_size - 16, uncompressed_size, data_offset + 16, crc32_checksum])
    outpath = (sys.argv[1] + "__" if len(sys.argv) <= 2 else sys.argv[2])
    for entry in file_entries:
        f.seek(entry[4])
        data = f.read(entry[2])
        if entry[2] != entry[3]:
            data = zlib.decompress(data, wbits=-15)
            if zlib.crc32(data) != entry[5]:
                print("Warning: invalid checksum")
        else:
            if entry[5] != 0:
                print("Warning: checksum is not zero for uncompressed file")
        fn = entry[0]
        outpath_entry = outpath + "/" + entry[0]
        last_slash = outpath_entry.rfind("/")
        if last_slash != -1:
            fn = outpath_entry[last_slash + 1:]
            outpath_entry = outpath_entry[:last_slash]
        os.makedirs(outpath_entry, exist_ok=True)
        with open(outpath_entry + "/" + fn, "wb") as wf:
            wf.write(data)
        os.utime(outpath_entry + "/" + fn, times=(entry[1], entry[1]))
