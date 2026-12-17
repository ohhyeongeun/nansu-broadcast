import random

from PIL import Image

from nansu import modern

FAST = modern.Argon2Params(time_cost=1, memory_kib=8 * 1024, parallelism=1)

SAMPLE = "내일 오후 3시 15분에 도서관 앞에서 만납시다. 날씨가 맑으면 좋겠네요!"


def make_cover(path, size=(160, 120), mode="RGB", seed=0):
    rnd = random.Random(seed)
    img = Image.new(mode, size)
    px = img.load()
    for y in range(size[1]):
        for x in range(size[0]):
            base = ((x * 3) % 256, (y * 2) % 256, (x + y) % 256)
            v = tuple(min(255, c + rnd.randint(0, 6)) for c in base)
            px[x, y] = v + ((200,) if mode == "RGBA" else ())
    img.save(path)
    return path
