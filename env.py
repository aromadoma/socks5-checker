import os
from dotenv import load_dotenv

load_dotenv()

URL = os.getenv("URL", "https://spys.one/en/socks-proxy-list/")
TIMEOUT = int(os.getenv("TIMEOUT", "5"))
MAX_RETRIES = int(os.getenv("MAX_RETRIES", "3"))
REDIS_MAX_RETRIES = int(os.getenv("REDIS_MAX_RETRIES", "3"))
REDIS_HOST = os.getenv("REDIS_HOST")
REDIS_PORT_OUT = os.getenv("REDIS_PORT_OUT", "6379")
REDIS_URL = f"redis://{REDIS_HOST}:{REDIS_PORT_OUT}/0" if REDIS_HOST else None
