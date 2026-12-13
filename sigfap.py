import argparse
import fcntl
import glob
import os
import selectors
import signal
import struct
import sys
import time

EV_KEY = 0x01
KEY_ESC = 1
KEY_BACKSPACE = 14
KEY_ENTER = 28
KEY_A = 30
KEY_C = 46
KEY_V = 47
KEY_B = 48
KEY_N = 49
KEY_M = 50
KEY_COMMA = 51
KEY_LEFTALT = 56
KEY_SPACE = 57
KEY_CAPSLOCK = 58
KEY_RIGHTALT = 100
KEY_LEFTMETA = 125
KEY_RIGHTMETA = 126
KEY_COMPOSE = 127

SPACE_ADJACENT = frozenset({
    KEY_C,
    KEY_V,
    KEY_B,
    KEY_N,
    KEY_M,
    KEY_COMMA,
    KEY_LEFTALT,
    KEY_RIGHTALT,
    KEY_LEFTMETA,
    KEY_RIGHTMETA,
    KEY_COMPOSE,
})

KEY_MAP = {
    "space": KEY_SPACE,
    "esc": KEY_ESC,
    "backspace": KEY_BACKSPACE,
    "capslock": KEY_CAPSLOCK,
}

DEFAULT_TARGETS = (
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "librewolf",
    "librewolf-bin",
    "zen-bin",
    "waterfox",
    "floorp",
    "chromium",
    "chrome",
    "google-chrome",
    "brave",
    "vivaldi-bin",
    "opera",
    "tor",
    "epiphany",
    "falkon",
    "qutebrowser",
)

INTERPRETERS = frozenset({
    "sh",
    "bash",
    "dash",
    "zsh",
    "python",
    "python3",
    "node",
    "electron",
})

EVENT_STRUCT = struct.Struct("llHHi")
EVENT_SIZE = EVENT_STRUCT.size


def ioc(direction, iocType, nr, size):
    return (direction << 30) | (size << 16) | (iocType << 8) | nr


EVIOCGBIT_EV = ioc(2, ord("E"), 0x20, 8)
EVIOCGBIT_KEY = ioc(2, ord("E"), 0x21, 96)
EVIOCSCLOCKID = ioc(1, ord("E"), 0xA0, 4)


def bitSet(buf, bit):
    idx = bit >> 3
    return idx < len(buf) and bool(buf[idx] & (1 << (bit & 7)))


def parseKey(raw):
    token = raw.strip().lower()
    if token in KEY_MAP:
        return KEY_MAP[token]
    try:
        code = int(token, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("bad key")
    if not (0 < code < 768):
        raise argparse.ArgumentTypeError("bad key range")
    return code


def readBytes(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return b""


def nameMatches(candidate, targets):
    if not candidate:
        return False
    for target in targets:
        if candidate == target or candidate == target + "-bin" or candidate == target + "-esr":
            return True
    return False


def collectTargetPids(targets):
    selfPid = os.getpid()
    myUid = os.geteuid()
    children = {}
    matched = set()

    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return set()

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if myUid != 0:
            try:
                if entry.stat().st_uid != myUid:
                    continue
            except OSError:
                continue

        statRaw = readBytes(f"/proc/{pid}/stat")
        if statRaw:
            rparen = statRaw.rfind(b")")
            if rparen != -1:
                parts = statRaw[rparen + 2:].split()
                if len(parts) >= 2 and parts[1].isdigit():
                    children.setdefault(int(parts[1]), []).append(pid)

        if pid == selfPid:
            continue

        candidates = []
        comm = readBytes(f"/proc/{pid}/comm").strip().decode("utf-8", "ignore").lower()
        if comm:
            candidates.append(comm)

        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            if exe.endswith(" (deleted)"):
                exe = exe[:-10]
            exeName = os.path.basename(exe).lower()
            if exeName:
                candidates.append(exeName)
        except OSError:
            pass

        cmdline = readBytes(f"/proc/{pid}/cmdline").split(b"\x00")
        if cmdline and cmdline[0]:
            cmd0 = os.path.basename(cmdline[0].decode("utf-8", "ignore")).lower()
            if cmd0:
                candidates.append(cmd0)
            if cmd0 in INTERPRETERS and len(cmdline) > 1 and cmdline[1] and not cmdline[1].startswith(b"-"):
                cmd1 = os.path.basename(cmdline[1].decode("utf-8", "ignore")).lower()
                if cmd1:
                    candidates.append(cmd1)

        if any(nameMatches(c, targets) for c in candidates):
            matched.add(pid)

    toKill = set()
    stack = list(matched)
    while stack:
        current = stack.pop()
        if current in toKill or current == selfPid:
            continue
        toKill.add(current)
        for child in children.get(current, ()):
            if child not in toKill:
                stack.append(child)

    return toKill


def sweepTargets(targets, dryRun):
    pids = collectTargetPids(targets)
    if dryRun:
        return sorted(pids)
    killed = 0
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except OSError:
            pass
    if killed:
        time.sleep(0.04)
        stragglers = collectTargetPids(targets)
        for pid in stragglers:
            try:
                os.kill(pid, signal.SIGKILL)
                killed += 1
            except OSError:
                pass
    return killed


class BurstDetector:
    def __init__(
        self,
        triggerCode,
        adjacentCodes,
        requiredTaps,
        minGap,
        maxGap,
        maxHold,
        grazeWindow,
        maxGrazes,
        cooldown,
    ):
        self.triggerCode = triggerCode
        self.adjacentCodes = adjacentCodes
        self.requiredTaps = requiredTaps
        self.minGap = minGap
        self.maxGap = maxGap
        self.maxHold = maxHold
        self.grazeWindow = grazeWindow
        self.maxGrazes = maxGrazes
        self.cooldown = cooldown
        self.heldNonAdjacent = set()
        self.triggerHeld = set()
        self.triggerDownTs = None
        self.lastTriggerEdgeTs = 0.0
        self.pressTimes = []
        self.grazeCount = 0
        self.cooldownUntil = 0.0

    def resetBurst(self):
        self.pressTimes.clear()
        self.grazeCount = 0

    def dropDevice(self, devId):
        self.triggerHeld.discard(devId)
        stale = [item for item in self.heldNonAdjacent if item[0] == devId]
        for item in stale:
            self.heldNonAdjacent.discard(item)

    def feed(self, devId, code, value, ts):
        if value == 2:
            return False

        if code != self.triggerCode:
            if value == 0:
                self.heldNonAdjacent.discard((devId, code))
                return False
            if value == 1:
                if code not in self.adjacentCodes:
                    self.heldNonAdjacent.add((devId, code))
                    self.resetBurst()
                    return False
                if self.pressTimes:
                    coincident = bool(self.triggerHeld) or (ts - self.lastTriggerEdgeTs) <= self.grazeWindow
                    if coincident and self.grazeCount < self.maxGrazes:
                        self.grazeCount += 1
                    else:
                        self.resetBurst()
            return False

        if value == 0:
            self.triggerHeld.discard(devId)
            self.lastTriggerEdgeTs = ts
            if self.triggerDownTs is not None:
                hold = ts - self.triggerDownTs
                self.triggerDownTs = None
                if hold > self.maxHold:
                    self.resetBurst()
            return False

        if value != 1:
            return False

        if devId in self.triggerHeld:
            return False

        self.triggerHeld.add(devId)
        self.triggerDownTs = ts
        self.lastTriggerEdgeTs = ts

        if ts < self.cooldownUntil:
            return False

        if self.heldNonAdjacent:
            self.resetBurst()
            return False

        if self.pressTimes:
            gap = ts - self.pressTimes[-1]
            if gap < self.minGap:
                return False
            if gap > self.maxGap:
                self.pressTimes = [ts]
                self.grazeCount = 0
                return False
            self.pressTimes.append(ts)
        else:
            self.pressTimes = [ts]
            self.grazeCount = 0

        if len(self.pressTimes) >= self.requiredTaps:
            self.resetBurst()
            self.cooldownUntil = ts + self.cooldown
            return True

        return False


class DevicePool:
    def __init__(self, triggerCode, detector):
        self.triggerCode = triggerCode
        self.detector = detector
        self.selector = selectors.DefaultSelector()
        self.pathToFd = {}
        self.fdToPath = {}
        self.fdClockMono = {}

    def isKeyboard(self, fd):
        evBits = bytearray(8)
        try:
            fcntl.ioctl(fd, EVIOCGBIT_EV, evBits, True)
        except OSError:
            return False
        if not bitSet(evBits, EV_KEY):
            return False
        keyBits = bytearray(96)
        try:
            fcntl.ioctl(fd, EVIOCGBIT_KEY, keyBits, True)
        except OSError:
            return False
        return (
            bitSet(keyBits, self.triggerCode)
            and bitSet(keyBits, KEY_A)
            and bitSet(keyBits, KEY_ENTER)
        )

    def scan(self):
        permErrors = 0
        for path in sorted(glob.glob("/dev/input/event*")):
            if path in self.pathToFd:
                continue
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            except PermissionError:
                permErrors += 1
                continue
            except OSError:
                continue

            if not self.isKeyboard(fd):
                os.close(fd)
                continue

            monoOk = False
            try:
                fcntl.ioctl(fd, EVIOCSCLOCKID, struct.pack("i", time.CLOCK_MONOTONIC))
                monoOk = True
            except OSError:
                pass

            self.pathToFd[path] = fd
            self.fdToPath[fd] = path
            self.fdClockMono[fd] = monoOk
            self.selector.register(fd, selectors.EVENT_READ)

        return permErrors

    def drop(self, fd):
        try:
            self.selector.unregister(fd)
        except (KeyError, ValueError):
            pass
        path = self.fdToPath.pop(fd, None)
        if path is not None:
            self.pathToFd.pop(path, None)
        self.fdClockMono.pop(fd, None)
        self.detector.dropDevice(fd)
        try:
            os.close(fd)
        except OSError:
            pass

    def drain(self, fd):
        triggered = False
        monoOk = self.fdClockMono.get(fd, False)
        while True:
            try:
                chunk = os.read(fd, EVENT_SIZE * 64)
            except BlockingIOError:
                break
            except OSError:
                self.drop(fd)
                return triggered

            if not chunk:
                self.drop(fd)
                return triggered

            usable = len(chunk) - (len(chunk) % EVENT_SIZE)
            if usable <= 0:
                continue

            for sec, usec, evType, code, value in EVENT_STRUCT.iter_unpack(chunk[:usable]):
                if evType != EV_KEY:
                    continue
                ts = (sec + usec * 1e-6) if monoOk else time.monotonic()
                if self.detector.feed(fd, code, value, ts):
                    triggered = True

        return triggered

    def closeAll(self):
        for fd in list(self.fdToPath):
            self.drop(fd)
        self.selector.close()


def buildParser():
    parser = argparse.ArgumentParser()
    parser.add_argument("targets", nargs="*")
    parser.add_argument("--key", type=parseKey, default=KEY_SPACE)
    parser.add_argument("--taps", type=int, default=3)
    parser.add_argument("--min-gap-ms", dest="minGapMs", type=int, default=35)
    parser.add_argument("--max-gap-ms", dest="maxGapMs", type=int, default=260)
    parser.add_argument("--max-hold-ms", dest="maxHoldMs", type=int, default=190)
    parser.add_argument("--graze-ms", dest="grazeMs", type=int, default=45)
    parser.add_argument("--max-grazes", dest="maxGrazes", type=int, default=2)
    parser.add_argument("--cooldown-ms", dest="cooldownMs", type=int, default=1000)
    parser.add_argument("--dry-run", dest="dryRun", action="store_true")
    return parser


def main():
    args = buildParser().parse_args()
    if args.taps < 2:
        sys.stderr.write("taps must be >= 2\n")
        return 2

    rawTargets = args.targets if args.targets else DEFAULT_TARGETS
    targets = tuple(sorted({t.strip().lower() for t in rawTargets if t.strip()}))
    if not targets:
        sys.stderr.write("no targets\n")
        return 2

    adjacent = SPACE_ADJACENT if args.key == KEY_SPACE else frozenset()
    detector = BurstDetector(
        triggerCode=args.key,
        adjacentCodes=adjacent,
        requiredTaps=args.taps,
        minGap=args.minGapMs / 1000.0,
        maxGap=args.maxGapMs / 1000.0,
        maxHold=args.maxHoldMs / 1000.0,
        grazeWindow=args.grazeMs / 1000.0,
        maxGrazes=args.maxGrazes,
        cooldown=args.cooldownMs / 1000.0,
    )

    pool = DevicePool(args.key, detector)
    permErrors = pool.scan()
    if not pool.fdToPath:
        pool.closeAll()
        if permErrors:
            sys.stderr.write("input perm denied\n")
        else:
            sys.stderr.write("no keyboards\n")
        return 1

    running = True

    def stopHandler(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stopHandler)
    signal.signal(signal.SIGTERM, stopHandler)

    sys.stdout.write(f"armed devs={len(pool.fdToPath)} taps={args.taps} key={args.key}\n")
    sys.stdout.flush()

    lastScan = time.monotonic()
    try:
        while running:
            events = pool.selector.select(timeout=2.0)
            for key, _mask in events:
                if pool.drain(key.fd):
                    result = sweepTargets(targets, args.dryRun)
                    if args.dryRun:
                        sys.stdout.write(f"dry pids={result}\n")
                    else:
                        sys.stdout.write(f"kill count={result}\n")
                    sys.stdout.flush()

            now = time.monotonic()
            if now - lastScan >= 2.0:
                lastScan = now
                pool.scan()
    finally:
        pool.closeAll()

    return 0


if __name__ == "__main__":
    sys.exit(main())