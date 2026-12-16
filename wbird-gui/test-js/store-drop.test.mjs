// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { DROP_EVENTS, isStoreFile, pickStoreDrop, dragCarriesStore } from "../ui/js/store-drop.js";

test("the drop events are the names tauri 2.13 emits", () => {
  assert.deepEqual(DROP_EVENTS, {
    enter: "tauri://drag-enter",
    over: "tauri://drag-over",
    leave: "tauri://drag-leave",
    drop: "tauri://drag-drop",
  });
});

test("a .db file is a store, whatever the case of its extension, and other files are not", () => {
  assert.equal(isStoreFile("/home/me/store.db"), true);
  assert.equal(isStoreFile("/home/me/STORE.DB"), true);
  assert.equal(isStoreFile("C:\\stores\\engagement.Db "), true);
  assert.equal(isStoreFile("/home/me/notes.txt"), false);
  assert.equal(isStoreFile("/home/me/store.db.bak"), false);
  assert.equal(isStoreFile(null), false);
});

test("a drop opens the first store among the dropped paths and counts the rest as skipped", () => {
  assert.deepEqual(pickStoreDrop(["/a/notes.txt", "/a/one.db", "/a/two.db"]), { path: "/a/one.db", skipped: 2 });
  assert.deepEqual(pickStoreDrop(["/a/one.db"]), { path: "/a/one.db", skipped: 0 });
});

test("a drop with no store opens nothing, and says how many items it ignored", () => {
  assert.deepEqual(pickStoreDrop(["/a/notes.txt", "/a/photo.png"]), { path: null, skipped: 2 });
  assert.deepEqual(pickStoreDrop(undefined), { path: null, skipped: 0 });
});

test("a drag entering the window is labelled by whether a store is among the paths", () => {
  assert.equal(dragCarriesStore(["/a/x.db"]), true);
  assert.equal(dragCarriesStore(["/a/x.txt"]), false);
  assert.equal(dragCarriesStore(undefined), false);
});
