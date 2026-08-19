from Crypto.Hash import SHAKE128, SHAKE256
import os

# H.init()
def H_init():
    return SHAKE256.new()


# G.init()
def G_init():
    return SHAKE128.new()


# H.Absorb(ctx, str)
def H_absorb(ctx, data):
    ctx.update(data)
    return ctx


# G.Absorb(ctx, str)
def G_absorb(ctx, data):
    ctx.update(data)
    return ctx


# H.Squeeze(ctx, ℓ)
def H_squeeze(ctx, length):
    return ctx.read(length)


# G.Squeeze(ctx, ℓ)
def G_squeeze(ctx, length):
    return ctx.read(length)


# H(str, ℓ)
def H(data, length):
    ctx = SHAKE256.new()
    ctx.update(data)
    return ctx.read(length)


# G(str, ℓ)
def G(data, length):
    ctx = SHAKE128.new()
    ctx.update(data)
    return ctx.read(length)



# seed = os.urandom(32)
# ctx = H_init()
# ctx = H_absorb(ctx,seed)
# for i in range(10):
#     print(H_squeeze(ctx,1))
