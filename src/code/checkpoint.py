# Durable local checkpoints. The server never supplies a trusted root.

import os

import utils


class CheckpointStore:
    def __init__(self, path):
        self.path = path
        if os.path.exists(path):
            loaded = utils.read_json(path)
            if not isinstance(loaded, dict) or not isinstance(loaded.get("objects"), dict):
                raise ValueError("invalid checkpoint file")
            self.data = loaded
        else:
            self.data = {"objects": {}}

    def _save(self):
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        utils.write_json_atomic(self.path, self.data)

    def current(self, object_id):
        entry = self.data["objects"].get(object_id)
        if not entry:
            return None
        return entry.get("current")

    def pending(self, object_id):
        entry = self.data["objects"].get(object_id)
        if not entry:
            return None
        return entry.get("pending")

    def set_pending(self, object_id, descriptor):
        entry = self.data["objects"].setdefault(
            object_id, {"current": None, "pending": None}
        )
        entry["pending"] = descriptor
        self._save()

    def clear_pending(self, object_id):
        entry = self.data["objects"].get(object_id)
        if not entry or entry.get("pending") is None:
            return
        entry["pending"] = None
        self._save()

    def commit(self, object_id, descriptor):
        entry = self.data["objects"].setdefault(
            object_id, {"current": None, "pending": None}
        )
        entry["current"] = descriptor
        entry["pending"] = None
        self._save()

    def delete(self, object_id):
        if object_id in self.data["objects"]:
            del self.data["objects"][object_id]
            self._save()
