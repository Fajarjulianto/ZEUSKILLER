"""Published IMPHNEN 2026 submission window, in Jakarta time."""

from datetime import datetime
from zoneinfo import ZoneInfo

JAKARTA = ZoneInfo("Asia/Jakarta")
START = datetime(2026, 12, 5, tzinfo=JAKARTA)
END = datetime(2026, 12, 6, tzinfo=JAKARTA)


def during_event(stamp: datetime | None = None) -> bool:
    return START <= (stamp or datetime.now(JAKARTA)) < END
