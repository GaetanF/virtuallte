"""vlte-audio: play and record VirtualLTE call audio, without Cuttlefish.

Connects to the PCM socket VirtualLTE serves ([voice] audio_socket,
SOCK_SEQPACKET, Cuttlefish voice contract v1 section 4) the way the
Cuttlefish WebRTC frontend does, and for every call whose media is up:

  --tone HZ        sends a sine tone as the microphone (default 440 Hz)
  --wav FILE       sends a WAV file instead (8 kHz, mono, 16-bit), looped
  --silence        sends silence
  --echo           sends back what it receives (remote hears itself)
  --record FILE    writes the received (downlink) audio to a WAV file

  vlte-audio -s /run/virtuallte/audio.sock --tone 1000 --record call.wav

Prints START/STOP and per-second levels. Linux only (SOCK_SEQPACKET).
"""

import argparse
import math
import socket
import struct
import sys
import time
import wave

START, STOP, AUDIO = 1, 2, 3
FMT_8K = 1
RATE = 8000
FRAME = 160          # 20 ms at 8 kHz
HDR = struct.Struct("<IIII")


def tone_source(hz, amplitude=8000):
    phase = 0.0
    step = 2 * math.pi * hz / RATE
    while True:
        out = []
        for _ in range(FRAME):
            out.append(int(amplitude * math.sin(phase)))
            phase += step
        yield struct.pack("<%dh" % FRAME, *out)


def wav_source(path):
    w = wave.open(path, "rb")
    if (w.getframerate(), w.getnchannels(), w.getsampwidth()) != (RATE, 1, 2):
        sys.exit("%s: need 8000 Hz mono 16-bit PCM" % path)
    data = w.readframes(w.getnframes())
    w.close()
    if not data:
        sys.exit("%s: empty" % path)
    pos, n = 0, FRAME * 2
    while True:
        chunk = b""
        while len(chunk) < n:
            take = data[pos:pos + n - len(chunk)]
            chunk += take
            pos = (pos + len(take)) % len(data)
        yield chunk


def silence_source():
    while True:
        yield b"\0" * (FRAME * 2)


def rms(pcm):
    s = struct.unpack("<%dh" % (len(pcm) // 2), pcm)
    return math.sqrt(sum(x * x for x in s) / len(s)) if s else 0.0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-s", "--socket", required=True)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--tone", type=float, metavar="HZ")
    src.add_argument("--wav")
    src.add_argument("--silence", action="store_true")
    src.add_argument("--echo", action="store_true")
    ap.add_argument("--record")
    args = ap.parse_args(argv)

    if args.wav:
        source = wav_source(args.wav)
    elif args.silence or args.echo:
        source = silence_source()
    else:
        source = tone_source(args.tone or 440.0)

    rec = None
    if args.record:
        rec = wave.open(args.record, "wb")
        rec.setnchannels(1)
        rec.setsampwidth(2)
        rec.setframerate(RATE)

    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(args.socket)
    print("connected to %s" % args.socket)
    call, seq, next_tx = 0, 0, 0.0
    rx_frames, rx_level, last_report = 0, 0.0, time.monotonic()
    s.settimeout(0.005)
    try:
        while True:
            now = time.monotonic()
            # Uplink: one 20 ms frame per period, paced on absolute deadlines.
            if call and now >= next_tx:
                if not args.echo:
                    pcm = next(source)
                    s.send(HDR.pack(AUDIO, call, seq, FMT_8K) + pcm)
                    seq = (seq + 1) & 0xffffffff
                next_tx += 0.020
                if now - next_tx > 0.1:
                    next_tx = now + 0.020
            try:
                pkt = s.recv(4096)
            except socket.timeout:
                continue
            if not pkt:
                print("server closed the socket")
                break
            if len(pkt) < HDR.size:
                continue
            ptype, cid, _, fmt = HDR.unpack_from(pkt)
            if ptype == START:
                call, seq, next_tx = cid, 0, time.monotonic()
                print("START call %d format %d" % (cid, fmt))
            elif ptype == STOP:
                print("STOP call %d" % cid)
                if cid == call:
                    call = 0
            elif ptype == AUDIO and cid == call:
                pcm = pkt[HDR.size:]
                rx_frames += 1
                rx_level = max(rx_level, rms(pcm))
                if rec:
                    rec.writeframes(pcm)
                if args.echo:
                    s.send(HDR.pack(AUDIO, call, seq, FMT_8K) + pcm)
                    seq = (seq + 1) & 0xffffffff
            if time.monotonic() - last_report >= 1.0:
                if call:
                    print("call %d: %d frames/s received, peak rms %.0f" %
                          (call, rx_frames, rx_level))
                rx_frames, rx_level = 0, 0.0
                last_report = time.monotonic()
    except KeyboardInterrupt:
        pass
    finally:
        if rec:
            rec.close()
        s.close()
    return 0

