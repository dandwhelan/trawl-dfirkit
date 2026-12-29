// Opens what the browser cannot by itself: Deflate64, the compression Windows and KAPE use in large zips, tar,
// which is what a UAC collection of a Linux machine is, and 7z, xz and bzip2. docs/app.js puts this into the worker as text, ahead of
// JEB_WORKER, as TRAWL_OPEN, so it is one function with all it needs.
//   inflate64(next, size)   ``next`` gives the packed bytes, a chunk at a time and then null. Returns the same kind of
//                           function for the unpacked bytes.
//   isTar(head)             whether the first 512 bytes are a tar's first header
//   untar(next, want, most) reads a tar once, from start to end, and keeps the files ``want(name, size)`` asks for
//   toBlob(next)            everything ``next`` gives, as a Blob, which the browser can keep on disk
//   unxz(next), bunzip(next) as ``inflate64``, for .xz and .bz2
//   sevenZip(file, want, most, onRead) reads a 7z, a Blob, as ``untar`` reads a tar
//   kind(head)              "7z", "xz", "bzip2" or ""
//   cannotOpen(head)        what to say about an archive of a kind that is not opened here, or ""
//   bodyRow(line)           one line of a bodyfile, the file list inside a UAC collection, or null. The server reads
//                           these too: backend/readers.py has the same rules, so change both.
// An archive is not to be trusted: every length in it is checked before it is used, and ``most`` caps what is kept.
(function (root) {
  "use strict";
  function unpack() {
    const damaged = () => new Error("The compressed file is damaged or cut short.");

    // ---------------------------------------------------------------- Deflate64
    // Deflate with a 64 KB window, two more distance codes, and a last length code that has 16 extra bits.
    const WINDOW = 65536, CHUNK = 262144, LONGEST = 65538, FAST = 10;
    const LEN_BASE = new Uint16Array([3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3]);
    const LEN_EXTRA = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16]);
    const DIST_BASE = new Uint16Array(32), DIST_EXTRA = new Uint8Array(32);
    for (let i = 0, base = 1; i < 32; i++) {
      DIST_EXTRA[i] = i < 4 ? 0 : (i >> 1) - 1;
      DIST_BASE[i] = base;
      base += 1 << DIST_EXTRA[i];
    }
    const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    // A code's symbols: ``fast`` is looked up with the next 10 bits (symbol and length together), and the few codes
    // longer than that are found a bit at a time from ``count`` and ``symbol``.
    function huffman(lengths) {
      const count = new Uint16Array(16), at = new Uint16Array(16), code = new Uint16Array(16);
      for (const n of lengths) count[n]++;
      count[0] = 0;
      let left = 1;
      for (let n = 1; n < 16; n++) {
        left = left * 2 - count[n];
        if (left < 0) throw damaged();
        at[n] = at[n - 1] + count[n - 1];
        code[n] = (code[n - 1] + count[n - 1]) << 1;
      }
      const symbol = new Uint16Array(lengths.length), fast = new Uint16Array(1 << FAST);
      for (let s = 0; s < lengths.length; s++) {
        const n = lengths[s];
        if (!n) continue;
        symbol[at[n]++] = s;
        let c = code[n]++, back = 0;
        if (n > FAST) continue;
        for (let i = 0; i < n; i++) { back = back << 1 | c & 1; c >>= 1; }
        for (let k = back; k < 1 << FAST; k += 1 << n) fast[k] = s << 4 | n;
      }
      return { count, symbol, fast };
    }

    const plain = new Uint8Array(288).fill(8, 0, 144).fill(9, 144, 256).fill(7, 256, 280).fill(8, 280, 288);
    const FIXED = [huffman(plain), huffman(new Uint8Array(32).fill(5))];

    const HEADER = 0, STORED = 1, CODES = 2, DONE = 3;
    // The most a block's header can take is under 600 bytes, and one length and distance under 8.
    const HEAD_ROOM = 1024, CODE_ROOM = 16;

    function inflate64(next, size) {
      let input = new Uint8Array(0), ip = 0, end = 0, ended = false; // packed bytes in hand
      let hold = 0, bits = 0;                                        // bits taken from them and not used yet
      let mode = HEADER, last = false, stored = 0, lit = null, dist = null;
      const out = new Uint8Array(WINDOW + CHUNK + LONGEST);
      let op = WINDOW, floor = WINDOW, made = 0;                     // floor is the oldest byte there is

      // At least 25 bits. Past the end these are zeros, which overrun() then finds.
      const fill = () => { while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; } };
      const overrun = () => ended && ip - (bits >> 3) > end;
      const take = (n) => { if (bits < n) fill(); const v = hold & ((1 << n) - 1); hold >>>= n; bits -= n; return v; };
      function slow(h) {
        let code = 0, first = 0, index = 0;
        for (let n = 1; n < 16; n++) {
          code |= take(1);
          const count = h.count[n];
          if (code - count < first) return h.symbol[index + code - first];
          index += count;
          first = (first + count) << 1;
          code <<= 1;
        }
        throw damaged();
      }
      function symbolOf(h) {
        if (bits < 15) fill();
        const e = h.fast[hold & (1 << FAST) - 1];
        if (!e) return slow(h);
        hold >>>= e & 15; bits -= e & 15;
        return e >> 4;
      }

      function header() {
        last = take(1) === 1;
        const type = take(2);
        if (type === 0) {
          // The rest of this byte is unused, and whole bytes already taken go back.
          ip -= bits >> 3;
          hold = bits = 0;
          if (ended && ip + 4 > end) throw damaged();
          stored = input[ip] | input[ip + 1] << 8;
          if ((stored ^ 0xffff) !== (input[ip + 2] | input[ip + 3] << 8)) throw damaged();
          ip += 4;
          mode = STORED;
        } else if (type === 1) {
          [lit, dist] = FIXED;
          mode = CODES;
        } else if (type === 2) {
          const lits = take(5) + 257, dists = take(5) + 1, n = take(4) + 4;
          if (lits > 286) throw damaged();
          const small = new Uint8Array(19), lengths = new Uint8Array(lits + dists);
          for (let i = 0; i < n; i++) small[ORDER[i]] = take(3);
          const h = huffman(small);
          for (let i = 0; i < lengths.length;) {
            const s = symbolOf(h);
            if (s < 16) { lengths[i++] = s; continue; }
            if (s === 16 && !i) throw damaged();
            const value = s === 16 ? lengths[i - 1] : 0;
            const times = s === 16 ? 3 + take(2) : s === 17 ? 3 + take(3) : 11 + take(7);
            if (i + times > lengths.length) throw damaged();
            lengths.fill(value, i, i += times);
          }
          if (!lengths[256]) throw damaged(); // a block with no end
          lit = huffman(lengths.subarray(0, lits));
          dist = huffman(lengths.subarray(lits));
          mode = CODES;
        } else throw damaged();
      }

      function codes(limit) {
        const fast = lit.fast, far = dist.fast, mask = (1 << FAST) - 1;
        while (op < limit && (ended || end - ip >= CODE_ROOM)) {
          while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; }
          let e = fast[hold & mask], s;
          if (e) { hold >>>= e & 15; bits -= e & 15; s = e >> 4; }
          else s = slow(lit);
          if (s < 256) { out[op++] = s; if (ended && overrun()) throw damaged(); continue; }
          if (s === 256) { mode = last ? DONE : HEADER; return; }
          s -= 257;
          if (s > 28) throw damaged();
          let len = LEN_BASE[s] + (LEN_EXTRA[s] ? take(LEN_EXTRA[s]) : 0);
          while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; }
          e = far[hold & mask];
          if (e) { hold >>>= e & 15; bits -= e & 15; s = e >> 4; }
          else s = slow(dist);
          if (s > 31) throw damaged();
          const back = DIST_BASE[s] + (DIST_EXTRA[s] ? take(DIST_EXTRA[s]) : 0);
          let from = op - back;
          if (from < floor || (ended && overrun())) throw damaged();
          if (len > 32 && back >= len) { out.copyWithin(op, from, from + len); op += len; }
          else while (len--) out[op++] = out[from++];
        }
      }

      function run(limit) {
        while (op < limit && mode !== DONE) {
          const have = end - ip;
          if (mode === HEADER) {
            if (!ended && have < HEAD_ROOM) return;
            header();
            if (overrun()) throw damaged();
          } else if (mode === STORED) {
            const n = Math.min(stored, have, limit - op);
            if (n <= 0 && stored) { if (ended) throw damaged(); return; }
            out.set(input.subarray(ip, ip + n), op);
            ip += n; op += n; stored -= n;
            if (!stored) mode = last ? DONE : HEADER;
          } else {
            if (!ended && have < CODE_ROOM) return;
            codes(limit);
            if (overrun()) throw damaged();
          }
        }
      }

      return async () => {
        const limit = WINDOW + CHUNK;
        while (op < limit && mode !== DONE) {
          while (!ended && end - ip < HEAD_ROOM) {
            // Whole bytes taken as bits go back first: a stored block starts by handing them back, and they
            // would be in the buffer before this one.
            ip -= bits >> 3;
            bits &= 7;
            hold &= (1 << bits) - 1;
            const chunk = await next();
            if (!chunk) { ended = true; break; }
            const left = input.subarray(ip, end), joined = new Uint8Array(left.length + chunk.length);
            joined.set(left);
            joined.set(chunk, left.length);
            input = joined; ip = 0; end = joined.length;
          }
          run(limit);
        }
        const n = op - WINDOW;
        made += n;
        if (made > size || (mode === DONE && made !== size)) throw damaged();
        if (!n) return null;
        const chunk = out.slice(WINDOW, op);
        floor = Math.max(0, floor - n);
        out.copyWithin(0, op - WINDOW, op);
        op = WINDOW;
        return chunk;
      };
    }

    // ---------------------------------------------------------------- tar
    const BLOCK = 512, MOST_FILES = 2e6, MOST_NAME = 1024 * 1024;
    const utf8 = new TextDecoder();
    const text = (b, at, n) => { let e = at; while (e < at + n && b[e]) e++; return utf8.decode(b.subarray(at, e)); };
    // Octal in text, or for a number too large for that, binary with the top bit of the first byte set.
    function number(b, at, n) {
      if (b[at] & 0x80) {
        if (b[at] & 0x40) return -1; // below zero
        let v = b[at] & 0x3f;
        for (let i = 1; i < n; i++) v = v * 256 + b[at + i];
        return v;
      }
      const s = text(b, at, n).trim();
      return s === "" ? 0 : /^[0-7]+$/.test(s) ? parseInt(s, 8) : -1;
    }
    const empty = (b) => b.every((x) => !x);
    // A header holds the sum of its own bytes, with the sum itself counted as spaces.
    function isTar(b) {
      if (b.length < BLOCK || empty(b.subarray(0, BLOCK))) return false;
      let sum = 256;
      for (let i = 0; i < BLOCK; i++) if (i < 148 || i >= 156) sum += b[i];
      return number(b, 148, 8) === sum;
    }
    // The records of a pax header: "<length> <name>=<value>\n", the length counting the whole record in bytes.
    function pax(b) {
      const got = {};
      for (let at = 0; at < b.length;) {
        let space = at;
        while (space < b.length && b[space] !== 32) space++;
        const n = Number(utf8.decode(b.subarray(at, space)));
        if (!Number.isInteger(n) || n < 5 || at + n > b.length) break;
        const line = utf8.decode(b.subarray(space + 1, at + n - 1)), eq = line.indexOf("=");
        if (eq > 0) got[line.slice(0, eq)] = line.slice(eq + 1);
        at += n;
      }
      return got;
    }
    const stamp = (s) => (s > 0 && s < 4102444800 ? new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ") : "");

    // Returns { files, blob, short, why }. A file is { name, size, when, at, from }: ``at`` is its place in the blob, or -1
    // when it was not kept, and ``from`` its place in the tar. ``short`` is true when the archive stops before its end:
    // what came before that is good, and ``why`` is what the reading of it said, if it said anything.
    // A name written twice is the later one, as tar itself has it.
    async function untar(next, want, most) {
      const files = new Map();
      let chunk = new Uint8Array(0), at = 0, short = false, why = "", held = 0, passed = 0;
      const some = async (n) => { // up to n bytes, or null at the end
        while (at === chunk.length) {
          let got = null;
          try { got = await next(); } catch (e) { short = true; why = e.message; }
          if (!got) return null;
          chunk = got; at = 0;
        }
        const part = chunk.subarray(at, at + n);
        at += part.length;
        passed += part.length;
        return part;
      };
      // All n bytes, or null. ``mayEnd`` is for a header: a tar may simply stop after its last file.
      const exact = async (n, mayEnd) => {
        const whole = new Uint8Array(n);
        for (let have = 0; have < n;) {
          const part = await some(n - have);
          if (!part) { if (have || !mayEnd) short = true; return null; }
          whole.set(part, have);
          have += part.length;
        }
        return whole;
      };
      const skip = async (n) => {
        while (n > 0) { const part = await some(n); if (!part) { short = true; return false; } n -= part.length; }
        return true;
      };
      const padding = (n) => (BLOCK - n % BLOCK) % BLOCK;

      async function* kept() {
        let longName = "", longLink = "", extra = {}, blank = false;
        for (;;) {
          const b = await exact(BLOCK, true);
          if (!b) return;
          if (empty(b)) { if (blank) return; blank = true; continue; } // two empty blocks end it
          blank = false;
          if (!isTar(b)) { short = true; return; }
          const type = String.fromCharCode(b[156] || 48), ustar = text(b, 257, 6) === "ustar";
          let size = number(b, 124, 12);
          if (extra.size !== undefined && "07".includes(type)) size = Number(extra.size);
          if (!Number.isSafeInteger(size) || size < 0) { short = true; return; }
          if ("LKxg".includes(type)) {
            if (size > MOST_NAME) { short = true; return; }
            const body = await exact(size);
            if (!body || !(await skip(padding(size)))) return;
            if (type === "L") longName = text(body, 0, size);
            else if (type === "K") longLink = text(body, 0, size);
            else if (type === "x") extra = pax(body);
            continue;
          }
          const prefix = ustar ? text(b, 345, 155) : "";
          const holes = type === "S" || Object.keys(extra).some((k) => k.startsWith("GNU.sparse."));
          const name = extra["GNU.sparse.name"] || extra.path || longName || (prefix ? prefix + "/" : "") + text(b, 0, 100);
          const link = extra.linkpath || longLink || text(b, 157, 100);
          const when = stamp(extra.mtime !== undefined ? Number(extra.mtime) : number(b, 136, 12));
          const whole = Number(extra["GNU.sparse.realsize"] || extra["GNU.sparse.size"] || number(b, 483, 12));
          longName = longLink = ""; extra = {};
          if (type === "1") { // another name for a file already seen
            const same = files.get(link);
            if (same) files.set(name, { ...same, name });
            continue;
          }
          if (holes) { // a file stored without its empty parts: listed with its true size, and not kept
            for (let more = type === "S" && b[482]; more;) { const b2 = await exact(BLOCK); if (!b2) return; more = b2[504]; }
            files.set(name, { name, size: whole >= 0 ? whole : 0, when, at: -1, from: -1 });
            if (!(await skip(size + padding(size)))) return;
            continue;
          }
          // Which time zone a Linux machine is in is most often said by where /etc/localtime leads, so that is kept as its words.
          if (type === "2" && link && /(?:^|\/)etc\/localtime$/.test(name) && files.size < MOST_FILES) {
            const words = new TextEncoder().encode(link);
            files.set(name, { name, size: words.length, when, at: held, from: passed });
            held += words.length;
            yield words;
            continue;
          }
          // Links, devices and the like have no contents, whatever the size says.
          if (!"07".includes(type)) { if (type > "7" && !(await skip(size + padding(size)))) return; continue; }
          if (name.endsWith("/")) continue;
          if (files.size >= MOST_FILES) { short = true; return; }
          const file = { name, size, when, at: -1, from: passed };
          files.delete(name);
          files.set(name, file);
          if (held + size <= most && want(name, size)) {
            const from = held;
            for (let left = size; left > 0;) {
              const part = await some(left);
              if (!part) { short = true; return; }
              left -= part.length;
              held += part.length;
              yield part.slice();
            }
            file.at = from;
            if (!(await skip(padding(size)))) return;
          } else if (!(await skip(size + padding(size)))) return;
        }
      }
      const parts = kept();
      const blob = await toBlob(async () => { const r = await parts.next(); return r.done ? null : r.value; });
      return { files: [...files.values()], blob, short, why };
    }

    async function toBlob(next) {
      let failed = null;
      const stream = new ReadableStream({
        async pull(c) {
          try {
            const chunk = await next();
            if (chunk) c.enqueue(chunk);
            else c.close();
          } catch (e) { failed = e; c.error(e); }
        },
      });
      try { return await new Response(stream).blob(); }
      catch (e) { throw failed || e; } // the browser's own error does not say what went wrong
    }

    // ---------------------------------------------------------------- what xz, bzip2 and 7z share
    const ELSEWHERE = " Unpack it with 7-Zip first, then drop the folder or a zip here.";
    const MOST_DICTIONARY = 1.5 * 1024 ** 3, NOTHING = new Uint8Array(0);

    // CRC32 eight bytes at a time. CRC64, which xz uses, in two halves.
    const CRC = Array.from({ length: 8 }, () => new Int32Array(256));
    const CRC64_LOW = new Int32Array(256), CRC64_HIGH = new Int32Array(256), BZ_CRC = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i, low = i, high = 0, b = i << 24;
      for (let k = 0; k < 8; k++) {
        c = c & 1 ? c >>> 1 ^ 0xedb88320 : c >>> 1;
        const odd = low & 1;
        low = low >>> 1 | high << 31;
        high >>>= 1;
        if (odd) { low ^= 0xd7870f42; high ^= 0xc96c5795; }
        b = b < 0 ? b << 1 ^ 0x04c11db7 : b << 1;
      }
      CRC[0][i] = c; CRC64_LOW[i] = low; CRC64_HIGH[i] = high; BZ_CRC[i] = b;
    }
    for (let k = 1; k < 8; k++) for (let i = 0; i < 256; i++) CRC[k][i] = CRC[k - 1][i] >>> 8 ^ CRC[0][CRC[k - 1][i] & 255];
    // ``crc`` is what the bytes before gave, or 0.
    function crc32(b, crc = 0) {
      const [t0, t1, t2, t3, t4, t5, t6, t7] = CRC;
      let c = ~crc, i = 0;
      for (; i + 8 <= b.length; i += 8) {
        c ^= b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
        c = t7[c & 255] ^ t6[c >>> 8 & 255] ^ t5[c >>> 16 & 255] ^ t4[c >>> 24] ^ t3[b[i + 4]] ^ t2[b[i + 5]] ^ t1[b[i + 6]] ^ t0[b[i + 7]];
      }
      for (; i < b.length; i++) c = c >>> 8 ^ t0[(c ^ b[i]) & 255];
      return ~c >>> 0;
    }
    const le32 = (b, at) => (b[at] | b[at + 1] << 8 | b[at + 2] << 16 | b[at + 3] << 24) >>> 0;

    // Bytes taken from ``next`` as they are wanted.
    function source(next) {
      let chunk = NOTHING, at = 0, over = false;
      const src = {
        passed: 0,
        async some(most) { // up to ``most`` bytes, or null at the end
          while (at === chunk.length) {
            const got = over ? null : await next();
            if (!got) { over = true; return null; }
            chunk = got; at = 0;
          }
          const part = chunk.subarray(at, at + most);
          at += part.length;
          src.passed += part.length;
          return part;
        },
        async read(n, into = new Uint8Array(n)) { // exactly n bytes
          for (let have = 0; have < n;) {
            const part = await src.some(n - have);
            if (!part) throw damaged();
            into.set(part, have);
            have += part.length;
          }
          return into;
        },
      };
      return src;
    }
    // A generator of pieces as the kind of function ``inflate64`` gives.
    const pieces = (parts) => async () => { const r = await parts.next(); return r.done ? null : r.value; };

    // ---------------------------------------------------------------- LZMA
    // Where each kind of probability is in one array. A length coder is choice, choice, low, middle and high.
    const IS_MATCH = 0, IS_REP = 192, REP_G0 = 204, REP_G1 = 216, REP_G2 = 228, REP0_LONG = 240;
    const SLOT = 432, SPEC = 688, ALIGN = 803, LEN = 819, REP_LEN = 1333, LITERAL = 1847;

    function dictionary(size) {
      const tooLarge = () => new Error("This file needs a dictionary of " + Math.ceil(size / 1024 ** 2) + " MB, which is more than the browser can give." + ELSEWHERE);
      if (size > MOST_DICTIONARY) throw tooLarge();
      try { return new Uint8Array(size); } catch (e) { throw tooLarge(); }
    }

    // The decoder. ``dic`` goes round: the caller takes what is new and sets ``pos`` back to 0 at its end. ``input``
    // holds packed bytes, with room to read a little past them, and ``rc`` is the range, the code and the place in it.
    function lzma(dic) {
      const size = dic.length, rc = new Int32Array(3);
      let input = NOTHING, probs = null, lc = 0, lpMask = 0, pbMask = 0;
      let state = 0, rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0, left = 0; // left of a match that reached the limit

      function bit(i) {
        const p = probs[i];
        let range = rc[0], code = rc[1];
        if (range >>> 24 === 0) { range <<= 8; code = code << 8 | input[rc[2]++]; }
        const bound = Math.imul(range >>> 11, p);
        if (code >>> 0 < bound >>> 0) {
          rc[0] = bound; rc[1] = code;
          probs[i] = p + (2048 - p >> 5);
          return 0;
        }
        rc[0] = range - bound; rc[1] = code - bound;
        probs[i] = p - (p >> 5);
        return 1;
      }
      function tree(at, bits) {
        let m = 1;
        for (let i = 0; i < bits; i++) m = m << 1 | bit(at + m);
        return m - (1 << bits);
      }
      function backwards(at, bits) { // the lowest bit first
        let m = 1, v = 0;
        for (let i = 0; i < bits; i++) { const b = bit(at + m); m = m << 1 | b; v |= b << i; }
        return v;
      }
      function direct(bits) { // bits with even odds
        let range = rc[0], code = rc[1], v = 0;
        for (let i = 0; i < bits; i++) {
          if (range >>> 24 === 0) { range <<= 8; code = code << 8 | input[rc[2]++]; }
          range >>>= 1;
          code = code - range | 0;
          const under = code >> 31; // all ones when the code was below the range
          code = code + (range & under) | 0;
          v = (v << 1) + under + 1;
        }
        rc[0] = range; rc[1] = code;
        return v >>> 0;
      }
      const length = (at, ps) => !bit(at) ? 2 + tree(at + 2 + ps * 8, 3) : !bit(at + 1) ? 10 + tree(at + 130 + ps * 8, 3) : 18 + tree(at + 258, 8);

      const self = {
        pos: 0, total: 0, // total is how many bytes since the dictionary was last emptied
        rc,
        props(byte) {
          if (byte >= 225) throw damaged();
          lc = byte % 9;
          const lp = (byte / 9 | 0) % 5;
          lpMask = (1 << lp) - 1;
          pbMask = (1 << (byte / 45 | 0)) - 1;
          probs = new Uint16Array(LITERAL + (0x300 << lc + lp));
          self.reset();
          return lc + lp;
        },
        reset() {
          if (!probs) throw damaged();
          probs.fill(1024);
          state = rep0 = rep1 = rep2 = rep3 = left = 0;
        },
        // The first five bytes of a stretch of packed bytes.
        start(bytes, at) {
          input = bytes;
          if (input[at]) throw damaged();
          rc[0] = -1;
          rc[1] = input[at + 1] << 24 | input[at + 2] << 16 | input[at + 3] << 8 | input[at + 4];
          rc[2] = at + 5;
        },
        more(bytes, at) { input = bytes; rc[2] = at; }, // the same bytes on, moved
        waiting: () => left,
        normalize() { if (rc[0] >>> 24 === 0) { rc[0] <<= 8; rc[1] = rc[1] << 8 | input[rc[2]++]; } return rc[1] === 0; },
        // Unpacks up to ``limit`` in the dictionary, or until the place in the input reaches ``inEnd``.
        // True when the stream's own end mark came.
        decode(limit, inEnd) {
          let pos = self.pos, total = self.total;
          let marked = false;
          // ``left`` is how much of a match is still to be copied: one that reaches the limit goes on next time.
          while (pos < limit) {
            if (!left) {
              if (rc[2] >= inEnd) break;
              const ps = total & pbMask;
              if (!bit(IS_MATCH + (state << 4) + ps)) {
                const before = total ? dic[pos ? pos - 1 : size - 1] : 0;
                const at = LITERAL + 0x300 * (((total & lpMask) << lc) + (before >> 8 - lc));
                let s = 1;
                if (state >= 7) { // after a match, the byte that match would have given helps to guess
                  let from = pos - (rep0 >>> 0) - 1;
                  if (from < 0) from += size;
                  let like = dic[from], mask = 0x100;
                  while (s < 0x100) {
                    like <<= 1;
                    const want = like & mask;
                    const b = bit(at + mask + want + s);
                    s = s << 1 | b;
                    mask &= b ? want : ~want;
                  }
                } else while (s < 0x100) s = s << 1 | bit(at + s);
                dic[pos++] = s;
                total++;
                state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
                continue;
              }
              if (!bit(IS_REP + state)) {
                rep3 = rep2; rep2 = rep1; rep1 = rep0;
                const n = length(LEN, ps);
                left = n;
                state = state < 7 ? 7 : 10;
                const slot = tree(SLOT + (Math.min(n - 2, 3) << 6), 6);
                if (slot < 4) rep0 = slot;
                else {
                  const bits = (slot >> 1) - 1, base = (2 | slot & 1) << bits;
                  if (slot < 14) rep0 = base + backwards(SPEC + (base >>> 0) - slot, bits);
                  else rep0 = base + (direct(bits - 4) << 4) + backwards(ALIGN, 4) | 0;
                  if (rep0 === -1) { marked = true; break; }
                }
                if (rep0 >>> 0 >= total || rep0 >>> 0 >= size) throw damaged();
              } else {
                if (!total) throw damaged();
                if (!bit(REP_G0 + state)) {
                  if (!bit(REP0_LONG + (state << 4) + ps)) { // one byte from the last distance
                    state = state < 7 ? 9 : 11;
                    left = 1;
                  }
                } else {
                  let far;
                  if (!bit(REP_G1 + state)) far = rep1;
                  else {
                    if (!bit(REP_G2 + state)) far = rep2;
                    else { far = rep3; rep3 = rep2; }
                    rep2 = rep1;
                  }
                  rep1 = rep0; rep0 = far;
                }
                if (!left) { left = length(REP_LEN, ps); state = state < 7 ? 8 : 11; }
              }
            }
            let from = pos - (rep0 >>> 0) - 1;
            if (from < 0) from += size;
            const n = Math.min(left, limit - pos);
            left -= n;
            total += n;
            if (from + n > size) for (let i = 0; i < n; i++) { dic[pos++] = dic[from++]; if (from === size) from = 0; }
            else if (n > 32 && rep0 >>> 0 >= n) { dic.copyWithin(pos, from, from + n); pos += n; }
            else for (let i = 0; i < n; i++) dic[pos++] = dic[from++];
          }
          self.pos = pos; self.total = total;
          return marked;
        },
      };
      return self;
    }

    // LZMA2: chunks of LZMA or of plain bytes, each saying how long it is. ``box`` keeps a dictionary for the next one.
    const lzma2Size = (p) => { if (p > 40) throw damaged(); return p === 40 ? 0xffffffff : (2 | p & 1) * 2 ** ((p >> 1) + 11); };
    async function* lzma2(src, declared, known, box = {}) {
      const size = Math.max(4096, Math.min(declared, known));
      if (!box.dic || box.dic.length !== size) box.dic = dictionary(size);
      const dic = box.dic, d = lzma(dic);
      const packed = new Uint8Array(65536 + 64);
      let needDictionary = true, needProps = true;
      for (;;) {
        const control = (await src.read(1))[0];
        if (!control) return;
        if (control >= 3 && control < 0x80) throw damaged();
        if (control === 1 || control >= 0xe0) { d.total = d.pos = 0; needDictionary = false; needProps = true; }
        else if (needDictionary) throw damaged();
        const head = await src.read(2);
        let n = head[0] * 256 + head[1] + 1;
        if (control < 0x80) { // stored as it is
          const bytes = await src.read(n);
          for (let at = 0; at < n;) {
            const some = Math.min(n - at, size - d.pos);
            dic.set(bytes.subarray(at, at + some), d.pos);
            at += some;
            d.total += some;
            d.pos = d.pos + some === size ? 0 : d.pos + some;
          }
          yield bytes;
          continue;
        }
        n += (control & 0x1f) * 65536;
        const more = await src.read(2), length = more[0] * 256 + more[1] + 1;
        const what = control >> 5 & 3;
        if (what >= 2) {
          if (d.props((await src.read(1))[0]) > 4) throw damaged();
          needProps = false;
        } else if (needProps) throw damaged();
        else if (what === 1) d.reset();
        await src.read(length, packed);
        packed.fill(0, length, length + 64);
        d.start(packed, 0);
        while (n > 0) {
          const end = Math.min(size, d.pos + n), from = d.pos;
          // Past the packed bytes means the sizes were wrong.
          if (d.decode(end, length + 1) || d.pos !== end) throw damaged();
          n -= end - from;
          const part = dic.slice(from, end);
          if (end === size) d.pos = 0;
          yield part;
        }
        if (d.waiting() || !d.normalize() || d.rc[2] !== length) throw damaged();
      }
    }

    // LZMA by itself, as 7z writes it: ``known`` bytes come out.
    async function* lzmaStream(src, props, known) {
      if (props.length < 5) throw damaged();
      const size = Math.max(4096, Math.min(le32(props, 1), known));
      const dic = dictionary(size), d = lzma(dic);
      d.props(props[0]);
      const hold = new Uint8Array(1 << 20);
      let end = 0, over = false;
      const top = async () => {
        while (!over && end < hold.length - 64) {
          const part = await src.some(hold.length - 64 - end);
          if (!part) { over = true; break; }
          hold.set(part, end);
          end += part.length;
        }
        hold.fill(0, end, end + 64);
      };
      await top();
      if (known && end < 5) throw damaged();
      d.start(hold, 0);
      for (let made = 0; made < known;) {
        if (!over && d.rc[2] > end - 64) {
          const at = d.rc[2];
          hold.copyWithin(0, at, end);
          end -= at;
          await top();
          d.more(hold, 0);
        }
        const from = d.pos, stop = Math.min(size, from + Math.min(known - made, CHUNK));
        const marked = d.decode(stop, over ? end + 1 : end - 63);
        if (d.rc[2] > end || (over && d.pos === from) || (marked && made + d.pos - from < known)) throw damaged();
        made += d.pos - from;
        const part = dic.slice(from, d.pos);
        if (d.pos === size) d.pos = 0;
        if (part.length) yield part;
      }
    }

    // ---------------------------------------------------------------- filters
    // Delta: each byte was stored as its difference from the one ``back`` places before.
    async function* delta(next, back) {
      const last = new Uint8Array(256);
      let at = 0;
      for (let part; (part = await next());) {
        for (let i = 0; i < part.length; i++) {
          part[i] += last[(at - back) & 255];
          last[at++ & 255] = part[i];
        }
        yield part;
      }
    }
    // x86 (BCJ): the packer wrote where each CALL and JMP goes as a place in the file, so that two calls to one place
    // look the same. This turns them back into distances. Returns how much of ``b`` is done.
    const MASK_OK = [1, 1, 1, 0, 1, 0, 0, 0], MASK_BIT = [0, 1, 2, 2, 3, 3, 3, 3];
    const topByte = (x) => x === 0 || x === 0xff;
    function x86(b, ip, keep) {
      if (b.length < 5) return 0;
      let mask = keep.mask, at = 0, last = -1;
      const limit = b.length - 4;
      for (;;) {
        let i = at;
        while (i < limit && (b[i] & 0xfe) !== 0xe8) i++;
        const gap = i - last;
        if (i >= limit) { keep.mask = gap > 3 ? 0 : mask << gap - 1 & 7; return i; }
        if (gap > 3) mask = 0;
        else {
          mask = mask << gap - 1 & 7;
          if (mask && (!MASK_OK[mask] || topByte(b[i + 4 - MASK_BIT[mask]]))) {
            last = i; mask = mask << 1 & 7 | 1; at = i + 1; continue;
          }
        }
        last = i;
        if (!topByte(b[i + 4])) { mask = mask << 1 & 7 | 1; at = i + 1; continue; }
        let from = b[i + 1] | b[i + 2] << 8 | b[i + 3] << 16 | b[i + 4] << 24, to;
        for (;;) {
          to = from - (ip + i + 5) | 0;
          if (!mask) break;
          const shift = MASK_BIT[mask] * 8;
          if (!topByte(to >>> 24 - shift & 0xff)) break;
          from = to ^ (shift ? (1 << 32 - shift) - 1 : -1);
        }
        b[i + 1] = to; b[i + 2] = to >> 8; b[i + 3] = to >> 16; b[i + 4] = to & 0x01000000 ? 0xff : 0;
        at = i + 5;
      }
    }
    async function* bcj(next, ip) {
      const keep = { mask: 0 };
      let rest = NOTHING;
      for (let part; (part = await next());) {
        let b = part;
        if (rest.length) { b = new Uint8Array(rest.length + part.length); b.set(rest); b.set(part, rest.length); }
        const done = x86(b, ip, keep);
        ip = ip + done | 0;
        rest = b.slice(done);
        if (done) yield b.subarray(0, done);
      }
      if (rest.length) yield rest;
    }

    // ---------------------------------------------------------------- xz
    const CHECK_SIZE = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];
    // A number of up to 63 bits, seven to a byte.
    function vli(b, at) {
      let v = 0;
      for (let i = 0; i < 9 && at.i < b.length; i++) {
        const x = b[at.i++];
        v += (x & 127) * 2 ** (7 * i);
        if (!(x & 128)) { if (!Number.isSafeInteger(v) || (i && !x)) break; return v; }
      }
      throw damaged();
    }

    async function* xzParts(next) {
      const src = source(next), box = {};
      let first = true;
      for (;;) {
        // Between and after streams there may be zeros, four at a time.
        let magic = await src.some(1);
        for (let zeros = 0; !magic || !magic[0]; magic = await src.some(1), zeros++) {
          if (!magic) { if (first || zeros % 4) throw damaged(); return; }
          if (first) throw damaged();
        }
        const head = new Uint8Array(12);
        head[0] = magic[0];
        head.set(await src.read(11), 1);
        if (![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0].every((x, i) => head[i] === x) || head[6] || head[7] > 15 || crc32(head.subarray(6, 8)) !== le32(head, 8)) throw damaged();
        first = false;
        const check = head[7], blocks = [];
        for (;;) {
          const size = (await src.read(1))[0];
          if (!size) break; // the index
          const header = new Uint8Array((size + 1) * 4);
          header[0] = size;
          header.set(await src.read(header.length - 1), 1);
          const body = header.subarray(0, header.length - 4), at = { i: 2 };
          if (crc32(body) !== le32(header, body.length) || header[1] & 0x3c) throw damaged();
          const packedSize = header[1] & 0x40 ? vli(body, at) : -1, plainSize = header[1] & 0x80 ? vli(body, at) : -1;
          const filters = [];
          for (let n = (header[1] & 3) + 1; n > 0; n--) {
            const id = vli(body, at), length = vli(body, at);
            if (at.i + length > body.length) throw damaged();
            filters.push({ id, props: body.subarray(at.i, at.i += length) });
          }
          while (at.i < body.length) if (body[at.i++]) throw damaged();
          const lzmaFilter = filters.pop();
          if (lzmaFilter.id !== 0x21 || lzmaFilter.props.length !== 1) throw new Error("This xz file is packed in a way the browser cannot open." + ELSEWHERE);
          const start = src.passed;
          let out = pieces(lzma2(src, lzma2Size(lzmaFilter.props[0]), plainSize < 0 ? Infinity : plainSize, box));
          for (const f of filters.reverse()) {
            if (f.id === 3 && f.props.length === 1) out = pieces(delta(out, f.props[0] + 1));
            else if (f.id === 4 && (!f.props.length || f.props.length === 4)) out = pieces(bcj(out, f.props.length ? le32(f.props, 0) | 0 : 0));
            else throw new Error("This xz file is packed in a way the browser cannot open." + ELSEWHERE);
          }
          let made = 0, crc = 0, low = -1, high = -1;
          for (let part; (part = await out());) {
            made += part.length;
            if (check === 1) crc = crc32(part, crc);
            else if (check === 4) for (let i = 0; i < part.length; i++) {
              const t = (low ^ part[i]) & 255;
              low = (low >>> 8 | high << 24) ^ CRC64_LOW[t];
              high = high >>> 8 ^ CRC64_HIGH[t];
            }
            yield part;
          }
          const packed = src.passed - start;
          if ((plainSize >= 0 && made !== plainSize) || (packedSize >= 0 && packed !== packedSize)) throw damaged();
          if ((await src.read((4 - packed % 4) % 4)).some((x) => x)) throw damaged();
          const sum = await src.read(CHECK_SIZE[check]);
          if (check === 1 && le32(sum, 0) !== crc) throw damaged();
          if (check === 4 && (le32(sum, 0) !== ~low >>> 0 || le32(sum, 4) !== ~high >>> 0)) throw damaged();
          blocks.push([header.length + packed + sum.length, made]);
        }
        // The index says again how long each block was. Then the end of the stream.
        const index = [0];
        const number = async () => {
          const bytes = [];
          do { bytes.push((await src.read(1))[0]); } while (bytes[bytes.length - 1] & 128 && bytes.length < 9);
          index.push(...bytes);
          return vli(bytes, { i: 0 });
        };
        if ((await number()) !== blocks.length) throw damaged();
        for (const [whole, made] of blocks) if ((await number()) !== whole || (await number()) !== made) throw damaged();
        while (index.length % 4) { if ((await src.read(1))[0]) throw damaged(); index.push(0); }
        if (crc32(new Uint8Array(index)) !== le32(await src.read(4), 0)) throw damaged();
        const foot = await src.read(12);
        if (crc32(foot.subarray(4, 10)) !== le32(foot, 0) || (le32(foot, 4) + 1) * 4 !== index.length + 4
          || foot[8] || foot[9] !== check || foot[10] !== 0x59 || foot[11] !== 0x5a) throw damaged();
      }
    }
    const unxz = (next) => pieces(xzParts(next));

    // ---------------------------------------------------------------- bzip2
    // The most a block of 900,000 bytes can take when packed, so that a whole one is in hand before it is read.
    const BZ_AHEAD = 2400000, BZ_BLOCK = 900000, GROUP = 50, BZ_FAST = 10;

    // A code's symbols, the highest bit first: ``fast`` by the next 10 bits, longer codes from ``limit`` and ``perm``.
    function bzCode(lengths, n) {
      const count = new Int32Array(21), limit = new Int32Array(21), base = new Int32Array(21);
      const perm = new Uint16Array(n), fast = new Uint16Array(1 << BZ_FAST);
      for (let s = 0; s < n; s++) count[lengths[s]]++;
      let code = 0, index = 0;
      const at = new Int32Array(21);
      for (let len = 1; len <= 20; len++) {
        at[len] = index;
        base[len] = index - code;
        code += count[len];
        if (code > 1 << len) throw damaged();
        limit[len] = code - 1;
        index += count[len];
        code <<= 1;
      }
      for (let s = 0; s < n; s++) {
        const len = lengths[s], i = at[len]++;
        perm[i] = s;
        if (len > BZ_FAST) continue;
        const first = i - base[len] << BZ_FAST - len;
        fast.fill(s << 5 | len, first, first + (1 << BZ_FAST - len));
      }
      return { limit, base, perm, fast };
    }

    async function* bzParts(next) {
      const src = source(next);
      let input = NOTHING, ip = 0, hold = 0, bits = 0, over = false;
      const top = async () => {
        if (over || input.length - ip >= BZ_AHEAD) return;
        const parts = [input.subarray(ip)];
        for (let have = parts[0].length; have < 2 * BZ_AHEAD;) {
          const part = await src.some(2 * BZ_AHEAD - have);
          if (!part) { over = true; break; }
          parts.push(part.slice());
          have += part.length;
        }
        const whole = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        parts.reduce((n, p) => (whole.set(p, n), n + p.length), 0);
        input = whole; ip = 0;
      };
      const get = (n) => { // up to 24 bits; past the end they are zeros, which short() finds
        while (bits < n) { hold = hold << 8 | input[ip++]; bits += 8; }
        bits -= n;
        return hold >>> bits & (1 << n) - 1;
      };
      const short = () => ip * 8 - bits > input.length * 8;
      const word = () => (get(16) * 65536 + get(16)) >>> 0;

      const tt = new Uint32Array(BZ_BLOCK), seq = new Uint8Array(256), mtf = new Uint8Array(256), counts = new Int32Array(256);
      const selectors = new Uint8Array(18002), lengths = new Uint8Array(258);
      const out = new Uint8Array(CHUNK + 256);
      for (let first = true; ; first = false) { // one stream after another
        await top();
        if (ip >= input.length) { if (first) throw damaged(); return; }
        if (!first && input[ip] === 0) { // zeros after the last stream
          for (;;) {
            if (input.subarray(ip).some((x) => x)) throw damaged();
            ip = input.length;
            await top();
            if (ip >= input.length) return;
          }
        }
        if (get(8) !== 0x42 || get(8) !== 0x5a || get(8) !== 0x68) throw damaged();
        const most = (get(8) - 0x30) * 100000;
        if (most < 100000 || most > BZ_BLOCK) throw damaged();
        let all = 0;
        for (;;) {
          await top();
          const magic = get(24), rest = get(24), crc = word();
          if (short()) throw damaged();
          if (magic === 0x177245 && rest === 0x385090) {
            if (crc !== all) throw damaged();
            break;
          }
          if (magic !== 0x314159 || rest !== 0x265359 || get(1)) throw damaged();
          const origin = get(24);
          let used = 0;
          for (let i = 0, rows = get(16); i < 16; i++) {
            if (!(rows & 0x8000 >> i)) continue;
            for (let j = 0, row = get(16); j < 16; j++) if (row & 0x8000 >> j) seq[used++] = i * 16 + j;
          }
          const groups = get(3), nsel = get(15), end = used + 1;
          if (!used || groups < 2 || groups > 6 || !nsel) throw damaged();
          const order = [0, 1, 2, 3, 4, 5];
          for (let i = 0; i < nsel; i++) {
            let j = 0;
            while (get(1)) if (++j >= groups) throw damaged();
            const g = order[j];
            for (; j; j--) order[j] = order[j - 1];
            order[0] = g;
            if (i < selectors.length) selectors[i] = g;
          }
          const codes = [];
          for (let t = 0; t < groups; t++) {
            let len = get(5);
            for (let s = 0; s <= end; s++) {
              for (;;) {
                if (len < 1 || len > 20) throw damaged();
                if (!get(1)) break;
                len += get(1) ? -1 : 1;
              }
              lengths[s] = len;
            }
            codes.push(bzCode(lengths, end + 1));
          }

          // The symbols: runs of the byte at the front (0 and 1), places in the move-to-front list, and the end.
          for (let i = 0; i < 256; i++) mtf[i] = i;
          counts.fill(0);
          let n = 0, run = 0, step = 1, group = 0, ofGroup = 0, code = null;
          for (;;) {
            if (!ofGroup) {
              if (group >= Math.min(nsel, selectors.length) || short()) throw damaged();
              code = codes[selectors[group++]];
              ofGroup = GROUP;
            }
            ofGroup--;
            while (bits < 20) { hold = hold << 8 | input[ip++]; bits += 8; }
            let s;
            const e = code.fast[hold >>> bits - BZ_FAST & (1 << BZ_FAST) - 1];
            if (e) { bits -= e & 31; s = e >> 5; }
            else {
              let len = BZ_FAST + 1, v;
              while (len <= 20 && (v = hold >>> bits - len & (1 << len) - 1) > code.limit[len]) len++;
              if (len > 20) throw damaged();
              bits -= len;
              s = code.perm[code.base[len] + v];
            }
            if (s < 2) {
              run += step << s;
              step <<= 1;
              if (run > most) throw damaged();
              continue;
            }
            if (run) {
              const byte = seq[mtf[0]];
              if (n + run > most) throw damaged();
              counts[byte] += run;
              tt.fill(byte, n, n += run);
              run = 0; step = 1;
            }
            if (s === end) break;
            let j = s - 1;
            const v = mtf[j];
            for (; j; j--) mtf[j] = mtf[j - 1];
            mtf[0] = v;
            if (n >= most) throw damaged();
            counts[seq[v]]++;
            tt[n++] = seq[v];
          }
          if (origin >= n || short()) throw damaged();

          // Undo the sort (Burrows and Wheeler), then the first run-length coding: after four alike, a count.
          for (let i = 0, sum = 0; i < 256; i++) { const c = counts[i]; counts[i] = sum; sum += c; }
          for (let i = 0; i < n; i++) tt[counts[tt[i] & 255]++] |= i << 8;
          let at = tt[origin] >>> 8, prev = -1, same = 0, op = 0, sum = -1;
          for (let i = 0; i < n; i++) {
            const entry = tt[at], byte = entry & 255;
            at = entry >>> 8;
            if (same === 4) {
              for (let k = 0; k < byte; k++) { out[op++] = prev; sum = sum << 8 ^ BZ_CRC[sum >>> 24 ^ prev]; }
              same = 0;
            } else {
              same = byte === prev ? same + 1 : 1;
              prev = byte;
              out[op++] = byte;
              sum = sum << 8 ^ BZ_CRC[sum >>> 24 ^ byte];
            }
            if (op >= CHUNK) { yield out.slice(0, op); op = 0; }
          }
          if (op) yield out.slice(0, op);
          if (~sum >>> 0 !== crc) throw damaged();
          all = ((all << 1 | all >>> 31) ^ crc) >>> 0;
        }
        bits -= bits % 8; // a stream ends on a whole byte
        ip -= bits >> 3;
        hold = bits = 0;
      }
    }
    const bunzip = (next) => pieces(bzParts(next));

    // ---------------------------------------------------------------- 7z
    const SEVEN = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], MOST_HEADER = 256 * 1024 ** 2, PIECE = 1 << 20;
    const PASSWORD = "This 7z has a password." + ELSEWHERE;
    const AES = "6f10701", COPY = "0", LZMA = "30101", LZMA2 = "21", DEFLATE = "40108", BZIP2 = "40202", X86 = "3030103", DELTA = "3";
    const METHODS = new Set([COPY, LZMA, LZMA2, DEFLATE, BZIP2, X86, DELTA]);
    const NAMED = { 30401: "PPMd", "303011b": "BCJ2" };

    // The bytes of a header, taken in order. Every length is checked against what is left.
    function reading(b) {
      let i = 0;
      const h = {
        left: () => b.length - i,
        take(n) { if (!(n >= 0) || n > b.length - i) throw damaged(); return b.subarray(i, i += n); },
        byte() { if (i >= b.length) throw damaged(); return b[i++]; },
        u32() { return le32(h.take(4), 0); },
        u64() { const low = h.u32(), v = h.u32() * 4294967296 + low; if (!Number.isSafeInteger(v)) throw damaged(); return v; },
        number() { // the top bits of the first byte say how many more follow
          const first = h.byte();
          let v = 0, mask = 0x80;
          for (let k = 0; k < 8; k++, mask >>= 1) {
            if (!(first & mask)) { v += (first & mask - 1) * 2 ** (8 * k); break; }
            v += h.byte() * 2 ** (8 * k);
          }
          if (!Number.isSafeInteger(v)) throw damaged();
          return v;
        },
        count(most = MOST_FILES) { const n = h.number(); if (n > most) throw damaged(); return n; },
        flags(n) {
          const got = [];
          for (let k = 0, x = 0; k < n; k++) { if (!(k & 7)) x = h.byte(); got.push((x & 0x80 >> (k & 7)) !== 0); }
          return got;
        },
        defined(n) { return h.byte() ? new Array(n).fill(true) : h.flags(n); },
        digests(n) { return h.defined(n).map((yes) => (yes ? h.u32() : null)); },
        expect(id) { if (h.byte() !== id) throw damaged(); },
      };
      return h;
    }

    // One block's recipe: the programs it goes through, and how their ends are joined.
    function folderOf(h) {
      const coders = [];
      let ins = 0, outs = 0;
      for (let n = h.count(64); n > 0; n--) {
        const flags = h.byte();
        const id = Array.from(h.take(flags & 15), (x, i) => (i ? x.toString(16).padStart(2, "0") : x.toString(16))).join("").replace(/^0+(?=.)/, "");
        const c = { id: id || "0", ins: 1, outs: 1, props: NOTHING };
        if (flags & 16) { c.ins = h.count(64); c.outs = h.count(64); }
        if (flags & 32) c.props = h.take(h.count(65536));
        ins += c.ins; outs += c.outs;
        coders.push(c);
      }
      if (!outs || ins < outs - 1 || ins > 256 || outs > 256) throw damaged();
      const binds = [];
      for (let i = 0; i < outs - 1; i++) binds.push({ in: h.count(256), out: h.count(256) });
      const packed = ins - binds.length, indices = [];
      if (packed === 1) { let i = 0; while (i < ins && binds.some((b) => b.in === i)) i++; indices.push(i); }
      else for (let i = 0; i < packed; i++) indices.push(h.count(256));
      return { coders, binds, indices, outs, crc: null, sizes: [], streams: 1, subs: [] };
    }

    function streamsInfo(h) {
      const info = { at: 0, packs: [], folders: [] };
      let id = h.byte();
      if (id === 6) { // where the packed bytes are
        info.at = h.number();
        const n = h.count();
        for (id = h.byte(); id; id = h.byte()) {
          if (id === 9) for (let i = 0; i < n; i++) info.packs.push(h.number());
          else if (id === 10) h.digests(n);
          else throw damaged();
        }
        if (info.packs.length !== n) throw damaged();
        id = h.byte();
      }
      if (id === 7) { // the blocks
        h.expect(11);
        const n = h.count();
        if (h.byte()) throw damaged();
        for (let i = 0; i < n; i++) info.folders.push(folderOf(h));
        h.expect(12);
        for (const f of info.folders) for (let i = 0; i < f.outs; i++) f.sizes.push(h.number());
        for (id = h.byte(); id; id = h.byte()) {
          if (id !== 10) throw damaged();
          h.digests(n).forEach((crc, i) => { info.folders[i].crc = crc; });
        }
        id = h.byte();
      }
      // A block's size is what comes out of the one end that goes nowhere.
      for (const f of info.folders) {
        const end = f.sizes.findIndex((_, i) => !f.binds.some((b) => b.out === i));
        if (end < 0) throw damaged();
        f.end = end; f.size = f.sizes[end];
      }
      let sizes = false, crcs = false;
      if (id === 8) { // the files in each block
        id = h.byte();
        if (id === 13) {
          let all = 0;
          for (const f of info.folders) { f.streams = h.count(); all += f.streams; }
          if (all > MOST_FILES) throw damaged();
          id = h.byte();
        }
        if (id === 9) {
          sizes = true;
          for (const f of info.folders) {
            let left = f.size;
            for (let i = 1; i < f.streams; i++) {
              const size = h.number();
              if (size > left) throw damaged();
              f.subs.push({ size, crc: null });
              left -= size;
            }
            if (f.streams) f.subs.push({ size: left, crc: null });
          }
          id = h.byte();
        }
        for (const f of info.folders) {
          if (!sizes && f.streams > 1) throw damaged();
          if (!sizes && f.streams) f.subs.push({ size: f.size, crc: null });
        }
        if (id === 10) {
          crcs = true;
          const wanting = [];
          for (const f of info.folders) {
            if (f.streams === 1 && f.crc !== null) f.subs[0].crc = f.crc;
            else wanting.push(...f.subs);
          }
          h.digests(wanting.length).forEach((crc, i) => { wanting[i].crc = crc; });
          id = h.byte();
        }
        if (id) throw damaged();
        id = h.byte();
      } else for (const f of info.folders) f.subs.push({ size: f.size, crc: null });
      if (!crcs) for (const f of info.folders) if (f.subs.length === 1) f.subs[0].crc = f.crc;
      if (id) throw damaged();
      // Which packed stream is each block's first.
      let used = 0;
      for (const f of info.folders) { f.pack = used; used += f.indices.length; }
      if (used !== info.packs.length) throw damaged();
      return info;
    }

    // Why a block cannot be opened here, or "".
    function cannot(f) {
      if (f.coders.some((c) => c.id === AES)) return PASSWORD;
      const other = f.coders.find((c) => !METHODS.has(c.id));
      if (other) return "Part of this 7z is packed with " + (NAMED[other.id] || "a method") + ", which the browser cannot open." + ELSEWHERE;
      if (f.coders.some((c) => c.ins !== 1 || c.outs !== 1)) throw damaged();
      return "";
    }

    function inflated(next) { // Deflate, which the browser does itself
      let failed = null;
      const reader = new ReadableStream({
        async pull(c) {
          try { const part = await next(); if (part) c.enqueue(part); else c.close(); }
          catch (e) { failed = e; c.error(e); }
        },
      }).pipeThrough(new DecompressionStream("deflate-raw")).getReader();
      return async () => {
        let got;
        try { got = await reader.read(); }
        catch (e) { throw failed || damaged(); }
        return got.done ? null : got.value;
      };
    }

    // A block's bytes unpacked: the packed stream through each program in turn.
    function unfold(file, info, f, onRead) {
      let at = 32 + info.at;
      for (let i = 0; i < f.pack; i++) at += info.packs[i];
      const stop = at + info.packs[f.pack];
      if (!(stop <= file.size)) throw damaged();
      let next = async () => {
        if (at >= stop) return null;
        const part = new Uint8Array(await file.slice(at, Math.min(stop, at + PIECE)).arrayBuffer());
        if (!part.length) throw damaged();
        at += part.length;
        if (onRead) onRead(part.length);
        return part;
      };
      // Coder ``i`` has input i and output i, since each has one of each.
      let i = f.indices[0];
      for (let steps = 0; ; steps++) {
        const c = f.coders[i];
        if (!c || steps >= f.coders.length) throw damaged();
        const size = f.sizes[i];
        if (c.id === LZMA) next = pieces(lzmaStream(source(next), c.props, size));
        else if (c.id === LZMA2) next = pieces(lzma2(source(next), lzma2Size(c.props.length === 1 ? c.props[0] : 255), size));
        else if (c.id === DEFLATE) next = inflated(next);
        else if (c.id === BZIP2) next = bunzip(next);
        else if (c.id === X86) next = pieces(bcj(next, c.props.length === 4 ? le32(c.props, 0) | 0 : 0));
        else if (c.id === DELTA) next = pieces(delta(next, c.props.length ? c.props[0] + 1 : 1));
        const on = f.binds.find((b) => b.out === i);
        if (!on) return next;
        i = on.in;
      }
    }

    // The header at the end: which blocks there are and which files. It is most often packed itself.
    async function sevenHeader(file) {
      const bytes = async (from, n) => new Uint8Array(await file.slice(from, from + n).arrayBuffer());
      const start = await bytes(0, 32);
      if (start.length < 32 || !SEVEN.every((x, i) => start[i] === x) || crc32(start.subarray(12)) !== le32(start, 8)) throw damaged();
      const s = reading(start.subarray(12)), offset = s.u64(), length = s.u64(), sum = s.u32();
      if (!length) return null; // an archive with nothing in it
      if (32 + offset + length > file.size || length > MOST_HEADER) throw damaged();
      let header = await bytes(32 + offset, length);
      if (crc32(header) !== sum) throw damaged();
      for (let depth = 0; header[0] === 23; depth++) { // packed
        if (depth > 3) throw damaged();
        const h = reading(header);
        h.byte();
        const info = streamsInfo(h), f = info.folders[0];
        if (info.folders.length !== 1 || f.size > MOST_HEADER) throw damaged();
        const no = cannot(f);
        if (no) throw new Error(no);
        const next = unfold(file, info, f, null), whole = new Uint8Array(f.size);
        let have = 0;
        for (let part; (part = await next());) {
          if (have + part.length > whole.length) throw damaged();
          whole.set(part, have);
          have += part.length;
        }
        if (have !== whole.length || (f.crc !== null && crc32(whole) !== f.crc)) throw damaged();
        header = whole;
      }
      return header;
    }

    // 100-nanosecond steps since 1601, as Windows counts.
    const fileTime = (low, high) => stamp(Math.floor((high * 4294967296 + low) / 1e7 - 11644473600));

    // Reads a 7z (``file`` is a Blob) and keeps the files ``want(name, size)`` asks for, up to ``most`` bytes in all.
    // Returns { files, folders, blob, short, why }. A file is { name, size, when, at, password }, ``at`` as for ``untar``
    // and ``when`` in UTC. ``why`` says what could not be had, ``short`` that the archive is damaged. Each block is
    // unpacked once, from its start to the last file wanted in it. ``onRead`` is told of the packed bytes read.
    async function sevenZip(file, want, most, onRead) {
      const header = await sevenHeader(file);
      let info = { at: 0, packs: [], folders: [] };
      const entries = [];
      if (header) {
        const h = reading(header);
        h.expect(1);
        let id = h.byte();
        if (id === 2) { for (let p = h.byte(); p; p = h.byte()) h.take(h.number()); id = h.byte(); }
        if (id === 3) { streamsInfo(h); id = h.byte(); }
        if (id === 4) { info = streamsInfo(h); id = h.byte(); }
        if (id === 5) {
          const n = h.count();
          let empty = new Array(n).fill(false), emptyFile = [], anti = [], names = null;
          const times = [], attributes = [];
          for (let p = h.byte(); p; p = h.byte()) {
            const size = h.number(), body = reading(h.take(size));
            if (p === 14) empty = body.flags(n);
            else if (p === 15) emptyFile = body.flags(empty.filter(Boolean).length);
            else if (p === 16) anti = body.flags(empty.filter(Boolean).length);
            else if (p === 17) {
              if (body.byte()) throw damaged();
              const all = new TextDecoder("utf-16le").decode(body.take(body.left()));
              names = all.split("\0");
              if (names.length !== n + 1) throw damaged();
            } else if (p === 20 || p === 21) {
              const has = body.defined(n);
              if (body.byte()) throw damaged();
              for (let i = 0; i < n; i++) {
                if (!has[i]) continue;
                if (p === 20) { const low = body.u32(); times[i] = fileTime(low, body.u32()); }
                else attributes[i] = body.u32();
              }
            }
          }
          if (n && !names) throw damaged();
          for (let i = 0, k = 0; i < n; i++) {
            const e = { name: names[i], when: times[i] || "", size: 0, stream: !empty[i], folder: false, anti: false };
            if (empty[i]) { e.folder = !emptyFile[k] || ((attributes[i] || 0) & 16) !== 0; e.anti = !!anti[k]; k++; }
            entries.push(e);
          }
          id = h.byte();
        }
        if (id) throw damaged();
      }

      // The files with contents are in the blocks, in order.
      const files = [], folders = [], empties = [], inBlock = info.folders.map(() => []);
      let block = 0, sub = 0;
      for (const e of entries) {
        if (e.anti) continue;
        if (e.folder) { folders.push(e.name); continue; }
        const got = { name: e.name, size: 0, when: e.when, at: -1, password: false };
        files.push(got);
        if (!e.stream) { empties.push(got); continue; }
        while (block < info.folders.length && sub >= info.folders[block].subs.length) { block++; sub = 0; }
        const f = info.folders[block];
        if (!f) throw damaged();
        const s = f.subs[sub++];
        got.size = s.size;
        got.password = f.coders.some((c) => c.id === AES);
        inBlock[block].push({ file: got, size: s.size, crc: s.crc });
      }

      let held = 0, asked = 0, short = false, why = "", got = 0;
      const wanted = (f) => held + asked + f.size <= most && want(f.name, f.size);
      const chosen = new Set();
      for (const f of files) if (wanted(f)) { chosen.add(f); asked += f.size; }
      for (const f of empties) if (chosen.has(f)) { f.at = 0; got++; }

      async function* kept() {
        for (let b = 0; b < info.folders.length; b++) {
          const list = inBlock[b];
          let last = list.length - 1;
          while (last >= 0 && !chosen.has(list[last].file)) last--;
          if (last < 0) continue;
          const no = cannot(info.folders[b]);
          if (no) { why = why || no; continue; }
          try {
            const next = unfold(file, info, info.folders[b], onRead);
            let part = NOTHING, at = 0;
            for (let i = 0; i <= last; i++) {
              const s = list[i], keep = chosen.has(s.file), from = held;
              let crc = 0;
              for (let left = s.size; left > 0;) {
                if (at === part.length) {
                  part = await next();
                  if (!part) throw damaged();
                  at = 0;
                }
                const some = part.subarray(at, at + left);
                at += some.length;
                left -= some.length;
                if (!keep) continue;
                if (s.crc !== null) crc = crc32(some, crc);
                held += some.length;
                yield some.slice();
              }
              if (!keep) continue;
              if (s.crc !== null && crc !== s.crc) throw damaged();
              s.file.at = from;
              got++;
            }
          } catch (e) { // what came before is good
            short = true;
            why = e.message;
          }
        }
      }
      const blob = await toBlob(pieces(kept()));
      if (why && !got) throw new Error(why);
      return { files, folders, blob, short, why };
    }

    // ---------------------------------------------------------------- which of these a file is
    const starts = (head, magic) => magic.every((x, i) => x === null || head[i] === x);
    const OPENED = [["7z", SEVEN], ["xz", [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]], ["bzip2", [0x42, 0x5a, 0x68, null, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59]]];
    const kind = (head) => (OPENED.find(([, magic]) => starts(head, magic)) || [""])[0];

    // ---------------------------------------------------------------- archives that are not opened
    const OTHERS = [["zstd", [0x28, 0xb5, 0x2f, 0xfd]], ["lz4", [0x04, 0x22, 0x4d, 0x18]], ["cab", [0x4d, 0x53, 0x43, 0x46, 0, 0, 0, 0]],
      ["rar", [0x52, 0x61, 0x72, 0x21, 0x1a, 7]]];
    function cannotOpen(head) {
      const other = OTHERS.find(([, magic]) => starts(head, magic));
      return other ? `This archive is ${other[0]}, which the browser cannot open. Unpack it first, then drop the folder here.` : "";
    }

    // ---------------------------------------------------------------- bodyfiles
    // hash|name|inode|mode|user|group|size|opened|modified|changed|created, the times in Unix seconds. A name can hold
    // the separator, so the fields after it are counted from the end.
    const BODY = /^[0-9A-Fa-f]*\|(.+)\|[^|]*\|([^|]*)\|([0-9]*)\|[0-9]*\|([0-9]+)\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?$/;
    const unixTime = (s) => { const n = Number(s); return n > 0 && n < 253402300800 ? new Date(n * 1000).toISOString().slice(0, 19).replace("T", " ") : ""; };
    function bodyRow(line) {
      const m = BODY.exec(line);
      if (!m) return null;
      const mode = m[2], again = m[1].endsWith(" ($FILE_NAME)"); // the same file, with its other set of times
      let path = m[1].replace(/ \(deleted(?:-realloc)?\)$/, "");
      const gone = path !== m[1], dead = mode.startsWith("l") && path.endsWith(" -> /dev/null");
      // A link is "name -> target", and UAC leaves a quote after the name.
      if (mode.startsWith("l")) path = path.split(path.includes("' -> ") ? "' -> " : " -> ")[0];
      // On Linux a backslash is part of a name, not a separator, so it is written %5C.
      if (path.startsWith("/")) path = path.replace(/\\(['"\\])/g, "$1").replaceAll("\\", "%5C");
      // Whether somebody may run it: "-rwxr-xr-x" as UAC writes it, "r/rrwxr-xr-x" as fls does.
      return { path, again, gone, folder: mode.startsWith("d"), link: mode.startsWith("l"), runs: /^(?:-|[r-]\/r)(?=.*[xst])[-rwxsStT]{9}$/.test(mode), size: Number(m[4]),
        void: dead, plain: /^(?:-|[r-]\/r)/.test(mode), // a link to nothing, and an ordinary file
        empty: m[4] === "0" && !gone && /^(?:-|[r-]\/r)/.test(mode), // an ordinary file that is there and holds nothing
        owner: Number(m[3]), open: /^(?:-|[r-]\/r).*w.$/.test(mode), // whose it is, by number, and whether every account may change it
        accessed: unixTime(m[5]), modified: unixTime(m[6]), changed: unixTime(m[7]), created: unixTime(m[8]) };
    }

    return { inflate64, isTar, untar, toBlob, bunzip, unxz, sevenZip, kind, cannotOpen, bodyRow };
  }
  root.TRAWL_UNPACK = unpack;
})(typeof window === "undefined" ? self : window);
