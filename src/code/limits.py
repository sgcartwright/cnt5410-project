# Size and rate limits for the secure object store.

# One framed JSON message, including base64. Defined here so the wire format
# and the object-size cap stay in one place. utils.MAX_MESSAGE_BYTES matches.
MAX_MESSAGE_BYTES = 32 * 1024 * 1024

BLOCK_SIZE = 4096
MAX_SAMPLE = 128

# The exact object cap is utils.LARGEST_CANONICAL_BYTES. It is the largest
# canonical blob whose JSON share command still fits in MAX_MESSAGE_BYTES.

USER_QUOTA_BYTES = 64 * 1024 * 1024

RATE_LIMIT_MAX = 100
RATE_LIMIT_WINDOW_SECONDS = 10
