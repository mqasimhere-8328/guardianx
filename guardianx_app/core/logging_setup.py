import logging
from logging.handlers import RotatingFileHandler
from ..config import LOG_PATH

def get_logger():
    log=logging.getLogger('guardianx'); log.setLevel(logging.INFO)
    if not log.handlers:
        h=RotatingFileHandler(LOG_PATH,maxBytes=1_000_000,backupCount=3,encoding='utf-8')
        h.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s')); log.addHandler(h)
    return log
