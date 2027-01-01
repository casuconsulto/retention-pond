// id3.mjs — ID3v2 read/write, the mutagen replacement for the
// javascript port (2026-12-31). mutagen was the only python library
// the master used for tagging (EasyID3 text frames + COMM/USLT);
// yt-dlp/ffmpeg/ffprobe/fpcalc were already subprocesses. this
// module covers exactly the frames the pond reads/writes:
//
//   TIT2 title, TPE1 artist, TALB album, TDRC date (TYER read too),
//   TRCK tracknumber, TCON genre, COMM comment (eng, desc ""),
//   USLT lyrics (eng, desc "")
//
// unknown frames (APIC cover art from yt-dlp/ffmpeg, PRIV, TXXX,
// ...) are preserved byte-for-byte. input v2.2/v2.3/v2.4; output
// v2.4 utf-8 text (encoding 3), like mutagen's default save.
// files with no tag get a fresh one prepended; the audio bytes
// (and any ID3v1 trailer) are untouched.
import fs from "node:fs";

const V22_MAP = {
  TT2: "TIT2", TP1: "TPE1", TAL: "TALB", TYE: "TYER", TRK: "TRCK",
  TCO: "TCON", COM: "COMM", ULT: "USLT", PIC: "APIC",
};

function synchsafe(buf, off) {
  return ((buf[off] & 0x7f) << 21) | ((buf[off + 1] & 0x7f) << 14) |
         ((buf[off + 2] & 0x7f) << 7) | (buf[off + 3] & 0x7f);
}

function synchsafe_bytes(n) {
  return Buffer.from([(n >> 21) & 0x7f, (n >> 14) & 0x7f,
                      (n >> 7) & 0x7f, n & 0x7f]);
}

// parse a file buffer -> {frames: [{id, payload}], audio: Buffer}
// frames keep raw payloads; text decoding is separate.
export function parse_id3(buf) {
  if (buf.length < 10 || buf.toString("latin1", 0, 3) !== "ID3") {
    return { frames: [], audio: buf, version: 0 };
  }
  const major = buf[3];
  const flags = buf[5];
  const size = synchsafe(buf, 6);
  const tag_end = Math.min(buf.length, 10 + size);
  let audio_off = tag_end;
  if (major === 4 && (flags & 0x10)) audio_off += 10; // footer
  const frames = [];
  let off = 10;
  // extended header (rare): skip it
  if (flags & 0x40) {
    if (major === 3 && off + 4 <= tag_end) {
      off += 4 + buf.readUInt32BE(off);
    } else if (major === 4 && off + 4 <= tag_end) {
      off += synchsafe(buf, off);
    }
  }
  while (off < tag_end) {
    if (buf[off] === 0) break; // padding
    let id, fsize, header_len;
    if (major === 2) {
      if (off + 6 > tag_end) break;
      id = buf.toString("latin1", off, off + 3);
      fsize = (buf[off + 3] << 16) | (buf[off + 4] << 8) | buf[off + 5];
      header_len = 6;
      id = V22_MAP[id] || id;
    } else {
      if (off + 10 > tag_end) break;
      id = buf.toString("latin1", off, off + 4);
      if (!/^[A-Z0-9]{4}$/.test(id)) break;
      fsize = major === 4 ? synchsafe(buf, off + 4)
                          : buf.readUInt32BE(off + 4);
      header_len = 10;
    }
    const start = off + header_len;
    if (fsize < 0 || start + fsize > tag_end) break;
    frames.push({ id, payload: Buffer.from(buf.subarray(start,
                                                        start + fsize)) });
    off = start + fsize;
  }
  return { frames, audio: buf.subarray(audio_off), version: major };
}

function decode_text(payload) {
  // text frame payload: encoding byte + text (v2.4 multi-value \0)
  if (!payload.length) return "";
  const enc = payload[0];
  const body = payload.subarray(1);
  let s;
  if (enc === 0) s = body.toString("latin1");
  else if (enc === 1) {
    // utf-16 with BOM
    if (body.length >= 2 && body[0] === 0xff && body[1] === 0xfe) {
      s = body.subarray(2).toString("utf16le");
    } else if (body.length >= 2 && body[0] === 0xfe && body[1] === 0xff) {
      const swapped = Buffer.alloc(body.length - 2);
      for (let i = 2; i + 1 < body.length; i += 2) {
        swapped[i - 2] = body[i + 1];
        swapped[i - 1] = body[i];
      }
      s = swapped.toString("utf16le");
    } else s = body.toString("utf16le");
  } else if (enc === 2) {
    const swapped = Buffer.alloc(body.length);
    for (let i = 0; i + 1 < body.length; i += 2) {
      swapped[i] = body[i + 1];
      swapped[i + 1] = body[i];
    }
    s = swapped.toString("utf16le");
  } else s = body.toString("utf8");
  return s.replace(/\0+$/, "");
}

function decode_lang_text(payload) {
  // COMM/USLT: encoding, lang(3), desc\0 (or \0\0 utf16), text
  if (payload.length < 4) return { lang: "", desc: "", text: "" };
  const enc = payload[0];
  const lang = payload.toString("latin1", 1, 4);
  const rest = payload.subarray(4);
  let desc_end = -1;
  if (enc === 1 || enc === 2) {
    for (let i = 0; i + 1 < rest.length; i += 2) {
      if (rest[i] === 0 && rest[i + 1] === 0) { desc_end = i; break; }
    }
  } else {
    desc_end = rest.indexOf(0);
  }
  if (desc_end < 0) return { lang, desc: "", text: "" };
  const desc = decode_text(Buffer.concat(
    [Buffer.from([enc]), rest.subarray(0, desc_end)]));
  const text = decode_text(Buffer.concat(
    [Buffer.from([enc]),
     rest.subarray(desc_end + ((enc === 1 || enc === 2) ? 2 : 1))]));
  return { lang, desc, text };
}

// read the pond's editable fields from a buffer.
// -> {artist,title,album,date,tracknumber,genre,lyrics,comment}
export function read_id3_fields(buf) {
  const { frames } = parse_id3(buf);
  const out = { artist: "", title: "", album: "", date: "",
                tracknumber: "", genre: "", lyrics: "", comment: "" };
  const map = { TPE1: "artist", TIT2: "title", TALB: "album",
                TDRC: "date", TYER: "date", TRCK: "tracknumber",
                TCON: "genre" };
  for (const f of frames) {
    if (map[f.id] && !out[map[f.id]]) {
      out[map[f.id]] = decode_text(f.payload).split("\0")[0];
    } else if (f.id === "USLT" && !out.lyrics) {
      out.lyrics = decode_lang_text(f.payload).text;
    } else if (f.id === "COMM" && !out.comment) {
      out.comment = decode_lang_text(f.payload).text;
    }
  }
  return out;
}

function text_frame(id, value) {
  const payload = Buffer.concat([Buffer.from([3]),
                                 Buffer.from(String(value), "utf8")]);
  return { id, payload };
}

function lang_text_frame(id, text) {
  // encoding 3, lang eng, desc "", text — mutagen COMM/USLT shape
  const payload = Buffer.concat([
    Buffer.from([3]), Buffer.from("eng", "latin1"), Buffer.from([0]),
    Buffer.from(String(text), "utf8")]);
  return { id, payload };
}

export function serialize_id3(frames, audio) {
  const parts = [];
  let size = 0;
  for (const f of frames) {
    const head = Buffer.concat([Buffer.from(f.id, "latin1"),
                                synchsafe_bytes(f.payload.length),
                                Buffer.from([0, 0])]);
    parts.push(head, f.payload);
    size += head.length + f.payload.length;
  }
  const header = Buffer.concat([Buffer.from("ID3", "latin1"),
                                Buffer.from([4, 0, 0]),
                                synchsafe_bytes(size)]);
  return Buffer.concat([header, ...parts, audio]);
}

// apply ops to the file at path, in place (atomicity is the
// caller's job, same as mutagen save):
//   ops.set: {TIT2: "x", ...} text frames to set (replace all of id)
//   ops.del: ["TALB", ...] frame ids to remove
//   ops.comm: string -> replace COMM eng/desc"" ; undefined = leave
//   ops.uslt: string -> replace all USLT with one; null -> delete
//             all USLT; undefined = leave
// throws on unreadable file.
export function write_id3_file(path, ops) {
  const buf = fs.readFileSync(path);
  let { frames, audio } = parse_id3(buf);
  const del = new Set(ops.del || []);
  const set = ops.set || {};
  for (const id of Object.keys(set)) del.add(id);
  if (ops.comm !== undefined) {
    // mutagen add(COMM eng desc"") replaces the same-hashkey frame,
    // other COMM frames stay
    frames = frames.filter((f) => {
      if (f.id !== "COMM") return true;
      const d = decode_lang_text(f.payload);
      return !(d.lang === "eng" && d.desc === "");
    });
  }
  if (ops.uslt !== undefined) del.add("USLT");
  frames = frames.filter((f) => !del.has(f.id));
  for (const [id, value] of Object.entries(set)) {
    frames.push(text_frame(id, value));
  }
  if (ops.comm !== undefined) frames.push(lang_text_frame("COMM",
                                                          ops.comm));
  if (ops.uslt) frames.push(lang_text_frame("USLT", ops.uslt));
  fs.writeFileSync(path, serialize_id3(frames, audio));
}
