"""Pure-Python core of Wire-Identity Trust Flagger.

The modules here consume structured Binary Ninja analysis facts (a backward
slice of an authorization-decision operand and the impersonation sites on that
path) and never parse raw bytes.  They import only the standard library.
"""
