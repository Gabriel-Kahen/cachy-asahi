# SPDX-License-Identifier: MIT
"""Check the compositor's bounded PNG at four independent TIFF sample points."""

import struct
import zlib

WIDTH, HEIGHT = 384, 288
PNG = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 24 << 10


def require(condition, message):
    if not condition:
        raise ValueError(message)


def paeth(left, above, diagonal):
    estimate = left + above - diagonal
    a, b, c = (abs(estimate - value) for value in (left, above, diagonal))
    return left if a <= b and a <= c else above if b <= c else diagonal


def rows(data):
    require(len(PNG) < len(data) <= MAX_BYTES and data.startswith(PNG), "Expected a bounded PNG capture")
    start, channels, compressed, ended = len(PNG), None, [], False
    while start < len(data):
        require(start + 12 <= len(data), "Truncated capture chunk")
        size, name = struct.unpack_from(">I4s", data, start)
        end = start + 8 + size
        require(end + 4 <= len(data) and zlib.crc32(data[start + 4:end]) == struct.unpack_from(">I", data, end)[0],
                "Invalid capture chunk size or CRC")
        body = data[start + 8:end]
        if start == len(PNG):
            require(name == b"IHDR" and size == 13, "Expected one PNG header")
            width, height, depth, color, compression, filtering, interlace = struct.unpack(">2I5B", body)
            require((width, height, depth, compression, filtering, interlace) == (WIDTH, HEIGHT, 8, 0, 0, 0)
                    and color in (2, 6), "Unexpected compositor capture format")
            channels = 3 if color == 2 else 4
        elif name == b"IDAT":
            compressed.append(body)
        elif name == b"IEND":
            require(size == 0 and end + 4 == len(data), "Invalid capture end")
            ended = True
        else:
            require(name[:1].islower(), "Unexpected critical capture chunk")
        start = end + 4
    require(ended and channels is not None and compressed, "Incomplete PNG capture")
    row_bytes = WIDTH * channels
    length = (row_bytes + 1) * HEIGHT
    inflater = zlib.decompressobj()
    raw = inflater.decompress(b"".join(compressed), length + 1)
    require(inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail and len(raw) == length,
            "PNG did not expand to the finite compositor frame")
    prior = bytearray(row_bytes)
    for start in range(0, length, row_bytes + 1):
        filter_type, row = raw[start], bytearray(raw[start + 1:start + row_bytes + 1])
        require(filter_type in range(5), "Unexpected PNG row filter")
        if filter_type:
            for i, value in enumerate(row):
                left = row[i - channels] if i >= channels else 0
                above = prior[i]
                if filter_type == 1:
                    prediction = left
                elif filter_type == 2:
                    prediction = above
                elif filter_type == 3:
                    prediction = (left + above) // 2
                else:
                    diagonal = prior[i - channels] if i >= channels else 0
                    prediction = paeth(left, above, diagonal)
                row[i] = (value + prediction) & 0xff
        yield row, channels
        prior = row


def samples(data):
    selected = []
    for y, (row, channels) in enumerate(rows(data)):
        if y in (72, 216):
            for x in (96, 288):
                start = x * channels
                pixel = row[start:start + channels]
                require(channels == 3 or pixel[3] == 255, "Unexpected translucent capture sample")
                selected.append([x, y, *pixel[:3]])
    return selected
