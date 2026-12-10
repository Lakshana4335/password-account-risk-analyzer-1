import math
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+"
AMBIGUOUS = set("Il1O0o")  # characters that look alike

_WORDS = """
anchor bridge candle dragon ember forest garden harbor island jungle kettle lantern
meadow nectar orchid pebble quartz river saddle thunder umbrella valley willow yonder
zephyr copper falcon marble violet summit breeze canyon amber basket cactus dolphin
eagle feather glacier hammer iceberg jasmine koala lemon magnet nickel ocean planet
quiver rocket sunset tiger unicorn velvet walnut xylophone yellow zebra apple banana
cherry desert engine flame granite honey indigo jacket kayak ladder mango needle olive
pepper quilt raven spice temple urban voyage wagon yogurt zigzag arrow beacon cobalt
delta echo fjord gadget hollow ivory jigsaw knight lunar mosaic nomad oasis prism
quasar ripple stone timber upward vortex whisper yarn zenith
"""
WORDLIST = list(dict.fromkeys(_WORDS.split()))  # remove any duplicates


def _clean(chars, avoid_ambiguous):
    if avoid_ambiguous:
        return "".join(c for c in chars if c not in AMBIGUOUS)
    return chars


def generate_password(length=16, lower=True, upper=True, digits=True,
                      symbols=True, avoid_ambiguous=False):
    """Return (password, estimated_entropy_bits). Uses secrets, never random."""
    groups = []
    if lower:
        groups.append(_clean(string.ascii_lowercase, avoid_ambiguous))
    if upper:
        groups.append(_clean(string.ascii_uppercase, avoid_ambiguous))
    if digits:
        groups.append(_clean(string.digits, avoid_ambiguous))
    if symbols:
        groups.append(SYMBOLS)
    if not groups:
        raise ValueError("Choose at least one character type.")
    if length < len(groups):
        raise ValueError("Length is too short for the chosen character types.")

    chars = [secrets.choice(g) for g in groups]  # one from each chosen type
    pool = "".join(groups)
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    bits = round(length * math.log2(len(pool)))
    return "".join(chars), bits


def generate_passphrase(words=5, separator="-", capitalize=True, add_number=True):
    """Return (passphrase, estimated_entropy_bits). Uses secrets, never random."""
    if words < 4:
        raise ValueError("Use at least 4 words.")
    chosen = [secrets.choice(WORDLIST) for _ in range(words)]
    bits = words * math.log2(len(WORDLIST))
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(100))
        bits += math.log2(100)
    return phrase, round(bits)