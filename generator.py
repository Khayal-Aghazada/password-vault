"""Password and passphrase generation using the OS's secure RNG (`secrets`)."""

from __future__ import annotations

import math
import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"
AMBIGUOUS = set("Il1O0o")

_WORDS_RAW = """
able acid acorn actor adapt agent alarm album alert alien alley alpha amber angle
ankle apple april apron arena armor arrow atlas attic audio autumn avocado badge
bagel baker bamboo banana banjo barn barrel basil basket beach beacon beard beaver
berry bike birch biscuit blade blanket blaze blender blossom board bonus border
bottle boulder bounce bracket branch brave bread breeze brick bridge broom brush
bubble bucket buffalo bundle butter button cabin cable cactus camel camera canal
candle canoe canvas canyon carbon cargo carpet carrot castle cattle cave cedar
cement cereal chalk channel chapter charm cheese cherry chess chimney cider cinema
circle citrus clam clay cliff clock cloud clover coach cobalt cocoa coconut coffee
comet copper coral cotton cougar couch crab cradle crane crater crayon cricket
crown crystal cube cupboard curtain cushion cycle dagger daisy dance dawn delta
denim desert diamond dinner dolphin donkey dragon drawer dream drum eagle earth
easel echo eclipse elbow elephant ember engine envelope falcon feather fence fern
ferry fiddle field figure flame flannel flask fleet flower flute forest fossil
fountain fox frost galaxy garden garlic gazelle gecko giant ginger glacier globe
goblet gold gorilla grape gravel guitar hammer harbor harvest hazel helmet heron
hickory honey hornet horizon hotel island ivory jacket jaguar jasmine jelly jigsaw
jungle kayak kernel kettle kitten koala ladder lagoon lantern laptop lava lemon
leopard lettuce lily linen lizard lobster locket lotus lumber magnet mango maple
marble meadow melon meteor mint mirror mitten monkey moose mosaic mountain muffin
museum mustard napkin nectar needle nickel noodle nutmeg oasis ocean octopus olive
onion orange orbit orchid otter owl oyster paddle palace panda paper parrot pasta
peach peanut pebble pelican pencil pepper piano pickle pigeon pillow pilot pine
pirate planet plum pocket pony popcorn potato prism pudding pumpkin puzzle quartz
quiver rabbit radar radish raft rain raven ribbon river robin rocket rose ruby
saddle saffron salmon sandal satin scarf sequoia shadow shark shell shovel silver
skate sketch sled slipper snail snow socket sofa solar sparrow spider spinach
spiral sponge spruce squash squid stable stamp star statue stone storm straw
studio sugar summit sunset swan tablet tango teapot temple thistle thunder tiger
timber toast tomato torch tower tractor trumpet tulip tundra tunnel turtle twig
umbrella unicorn valley vanilla velvet violin volcano waffle wagon walnut walrus
wander water whale wheat whistle willow window winter wizard wolf yacht yarn
yogurt zebra zephyr zinc zipper
"""
WORDS = sorted(set(_WORDS_RAW.split()))


def generate_password(
    length: int = 20,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    pools = [p for p, on in ((LOWER, lower), (UPPER, upper), (DIGITS, digits), (SYMBOLS, symbols)) if on]
    if not pools:
        raise ValueError("Pick at least one character type.")
    if avoid_ambiguous:
        pools = [''.join(c for c in p if c not in AMBIGUOUS) for p in pools]
    if length < len(pools):
        raise ValueError(f"Length must be at least {len(pools)} for the chosen character types.")

    # Guarantee one character from each chosen pool, fill the rest from all, then shuffle.
    alphabet = "".join(pools)
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    for i in range(len(chars) - 1, 0, -1):  # Fisher-Yates with secure RNG
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def generate_passphrase(words: int = 6, separator: str = "-", capitalize: bool = False, add_number: bool = False) -> str:
    if words < 1:
        raise ValueError("Need at least one word.")
    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    if add_number:
        idx = secrets.randbelow(len(chosen))
        chosen[idx] += str(secrets.randbelow(10))
    return separator.join(chosen)


def password_entropy_bits(length: int, lower=True, upper=True, digits=True, symbols=True, avoid_ambiguous=False) -> float:
    size = 0
    for pool, on in ((LOWER, lower), (UPPER, upper), (DIGITS, digits), (SYMBOLS, symbols)):
        if on:
            size += len([c for c in pool if not (avoid_ambiguous and c in AMBIGUOUS)])
    return length * math.log2(size) if size else 0.0


def passphrase_entropy_bits(words: int, add_number: bool = False) -> float:
    bits = words * math.log2(len(WORDS))
    if add_number:
        bits += math.log2(10)
    return bits


def estimate_strength(password: str) -> tuple[int, str]:
    """Rough strength estimate for a user-typed password: (score 0-4, label)."""
    if not password:
        return 0, "Empty"
    size = 0
    if any(c in LOWER for c in password):
        size += 26
    if any(c in UPPER for c in password):
        size += 26
    if any(c in DIGITS for c in password):
        size += 10
    if any(not c.isalnum() for c in password):
        size += 33
    bits = len(password) * math.log2(max(size, 2))
    # Penalise heavy repetition (e.g. "aaaaaaaa").
    if len(set(password)) <= max(2, len(password) // 4):
        bits /= 2
    if bits < 40:
        return 1, "Weak"
    if bits < 60:
        return 2, "Fair"
    if bits < 80:
        return 3, "Good"
    return 4, "Strong"
