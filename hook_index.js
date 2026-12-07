// Frida script — Endfield VFS index load/decrypt hook (name-based, no RVA)
// frida -f Endfield.exe -l hook_index.js
//
// The game stores StreamingAssets/index_main.json as
//     Base64( P[i] + KEY[i % 46] )   KEY = "Assets/Beyond/DynamicAssets/Gameplay/UI/Fonts/"
// This script hooks the string-protection helper + index (de)serializer,
// and dumps any argument that decrypts to JSON with that key.
'use strict';

const KEY = 'Assets/Beyond/DynamicAssets/Gameplay/UI/Fonts/';

function decrypt(b64) {
  const raw = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++)
    out[i] = (raw.charCodeAt(i) - KEY.charCodeAt(i % KEY.length)) & 0xff;
  return new TextDecoder('utf-8', { fatal: false }).decode(out);
}

function looksLikeIndex(s) {
  if (!s) return false;
  const t = s.replace(/^\uFEFF/, '').trimStart();
  return (t[0] === '{' || t[0] === '[') && t.includes('"files"') && t.includes('"isInitial"');
}

let STRING_KLASS = null;

function readIl2CppString(p) {
  if (p.isNull() || !STRING_KLASS) return null;
  try {
    if (p.readPointer().compare(STRING_KLASS) !== 0) return null;
    const len = p.add(0x10).readS32();
    if (len <= 0 || len > 4 * 1024 * 1024) return null;
    return p.add(0x14).readUtf16String(len);
  } catch (e) { return null; }
}

function main() {
  const GA = Process.getModuleByName('GameAssembly.dll');
  const E = n => GA.getExportByName(n);
  const P = Process.pointerSize;

  const domain_get       = new NativeFunction(E('il2cpp_domain_get'), 'pointer', []);
  const domain_get_asm   = new NativeFunction(E('il2cpp_domain_get_assemblies'), 'pointer', ['pointer', 'pointer']);
  const asm_get_image    = new NativeFunction(E('il2cpp_assembly_get_image'), 'pointer', ['pointer']);
  const class_from_name  = new NativeFunction(E('il2cpp_class_from_name'), 'pointer', ['pointer', 'pointer', 'pointer']);
  const class_get_method = new NativeFunction(E('il2cpp_class_get_method_from_name'), 'pointer', ['pointer', 'pointer', 'int']);
  const method_get_name  = new NativeFunction(E('il2cpp_method_get_name'), 'pointer', ['pointer']);

  const domain = domain_get();
  const cnt = Memory.alloc(P);
  const asms = domain_get_asm(domain, cnt);
  const n = cnt.readUInt();

  function findClass(ns, name) {
    const nsB = Memory.allocUtf8String(ns), nmB = Memory.allocUtf8String(name);
    for (let i = 0; i < n; i++) {
      const img = asm_get_image(asms.add(i * P).readPointer());
      if (img.isNull()) continue;
      const k = class_from_name(img, nsB, nmB);
      if (!k.isNull()) return k;
    }
    return null;
  }

  const strK = findClass('System', 'String');
  STRING_KLASS = strK;

  function tryHook(klass, ns, name, argc, argCount) {
    const m = class_get_method(klass, Memory.allocUtf8String(name), argc);
    if (m.isNull()) return;
    const mi = m.readPointer();          // methodPointer @ +0
    const label = ns + '.' + name + '(' + argc + ')';
    console.log('[+] hook ' + label + ' @ ' + mi);
    Interceptor.attach(mi, {
      onEnter(args) {
        for (let i = 1; i <= argCount; i++) {
          const s = readIl2CppString(args[i]);
          if (!s || s.length < 16) continue;
          let plain = null;
          try { plain = decrypt(s); } catch (e) { continue; }
          if (looksLikeIndex(plain)) {
            console.log('\n===== INDEX CAPTURED via ' + label + ' (arg#' + i + ') =====');
            console.log(plain.slice(0, 800) + ' ...');
            send({ hook: label, plain: plain });
            break;
          }
        }
      }
    });
  }

  // 1) the index serializer/deserializer
  const ri = findClass('Beyond.Resource.HotUpdate', 'ResourceIndex');
  if (ri) { tryHook(ri, 'ResourceIndex', 'Deserialize', 1, 2); tryHook(ri, 'ResourceIndex', 'Serialize', 1, 2); }
  const lrp = findClass('Beyond.Resource.HotUpdate', 'LocalResPref');
  if (lrp) { tryHook(lrp, 'LocalResPref', 'Deserialize', 1, 2); tryHook(lrp, 'LocalResPref', 'Serialize', 0, 2); }

  // 2) the obfuscated string-protection helper
  const sec = findClass('Beyond.Security', 'IOOO000iiI');
  if (sec) {
    for (const [nm, argc, ac] of [['Encrypt', 2, 3], ['EncryptBytes', 2, 3], ['IOoOIiII', 2, 3],
                                  ['_Encrypt', 2, 3], ['FromBase64String', 3, 4], ['IooiIIO', 3, 4]]) {
      tryHook(sec, 'Beyond.Security.IOOO000iiI', nm, argc, ac);
    }
  }
}

setImmediate(main);
