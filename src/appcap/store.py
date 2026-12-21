"""Single local SQLite log, with cheap summaries and a cursor for AI readers."""

import json
import sqlite3
from pathlib import Path

FIELDS = ("session", "device", "method", "host", "path", "rule", "status", "action")


class Store:
    def __init__(self, state: Path, max_flows: int | None = None):
        path = state / "flows.sqlite3"
        if max_flows is None:
            if not path.is_file():
                raise ValueError("还没有抓包记录，请先启动 appcap start")
            self.db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        else:
            self.db = sqlite3.connect(path)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute("""
                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session TEXT, device TEXT, method TEXT, host TEXT, path TEXT,
                    rule TEXT, status INTEGER, action TEXT, started TEXT,
                    duration_ms INTEGER, error TEXT, data TEXT NOT NULL
                )""")
        self.db.row_factory = sqlite3.Row
        self.max_flows = max_flows

    def save(self, summary, data) -> int:
        with self.db:
            result = self.db.execute(
                """
                INSERT INTO flows (session,device,method,host,path,rule,status,action,
                                   started,duration_ms,error,data)
                VALUES (:session,:device,:method,:host,:path,:rule,:status,:action,
                        :started,:duration_ms,:error,:data)
                """,
                {**summary, "data": json.dumps(data, allow_nan=False)},
            )
            rowid = result.lastrowid
            self.db.execute("DELETE FROM flows WHERE id <= ?", (rowid - self.max_flows,))
        return rowid

    def latest(self) -> int:
        return self.db.execute("SELECT coalesce(max(id), 0) FROM flows").fetchone()[0]

    def select(self, filters, *, limit=20, after=0, full=False, ascending=False, group=False, rowid=None):
        cond = ["id > ?"]
        params = [after]
        for key in FIELDS:
            if filters.get(key) is not None:
                cond.append(f"{key} = ?")
                params.append(filters[key])
        if rowid is not None:
            cond.append("id = ?")
            params.append(rowid)
        cols = "id,session,device,method,host,path,rule,status,action,started,duration_ms,error"
        if full:
            cols += ",data"
        group_by = ""
        order = "id ASC" if ascending else "id DESC"
        if group:
            cols = """host,method,path,count(*) AS hits,max(id) AS last_id,
                      sum(CASE WHEN status >= 400 OR error IS NOT NULL THEN 1 ELSE 0 END) AS failed,
                      round(avg(duration_ms),1) AS avg_ms"""
            group_by, order = "GROUP BY host,method,path", "last_id DESC"
        query = f"SELECT {cols} FROM flows WHERE {' AND '.join(cond)} {group_by} ORDER BY {order} LIMIT ?"
        for row in self.db.execute(query, [*params, limit]):
            item = dict(row)
            if full:
                item.update(json.loads(item.pop("data")))
            yield item

    def close(self):
        self.db.close()
