# sigfap

evdev panic switch that SIGKILLs browsers on 3 quick spacebar taps when footsteps get close and one hand is busy.

[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-0060DF?style=flat&logo=mozilla&logoColor=white&labelColor=202124)](https://opensource.org/licenses/MPL-2.0)


## Usage

Needs read access to `/dev/input/event*` (run as root or add your user to the `input` group).

```sh
python3 sigfap.py [options] [targets...]
```

## Options

- `targets`: process names to kill, including children (defaults to common browsers)
- `--key`: trigger key (`space`, `esc`, `backspace`, `capslock`, or evdev keycode; default: `space`)
- `--taps`: number of taps to trigger, minimum 2 (default: `3`)
- `--min-gap-ms`: minimum ms between taps to filter bounce (default: `35`)
- `--max-gap-ms`: maximum ms between taps before resetting (default: `260`)
- `--max-hold-ms`: maximum ms a tap can be held down (default: `190`)
- `--graze-ms`: ms window to forgive nearby keys when using `space` (default: `45`)
- `--max-grazes`: max nearby key hits forgiven per burst (default: `2`)
- `--cooldown-ms`: ms cooldown after triggering (default: `1000`)
- `--dry-run`: print matched PIDs instead of sending SIGKILL