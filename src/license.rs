use std::cmp::Ordering;
use std::fs;
use std::process::Command;

#[path = "license_pubkey.rs"]
mod license_pubkey;

const APP_DOMAIN_TAG: &str = "INTELIZER-NFC-STUDIO-PRO-V1";
const KEY_BYTES: usize = 128; // RSA-1024
const RSA_EXPONENT: u64 = 65537;

fn run_wmic(args: &[&str]) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        Command::new("wmic")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Command::new("wmic")
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    }
}

pub fn get_hardware_id() -> String {
    let cpu = run_wmic(&["cpu", "get", "ProcessorId"]);
    let board = run_wmic(&["csproduct", "get", "UUID"]);
    let disk = run_wmic(&["diskdrive", "get", "SerialNumber"]);

    let mut payload = Vec::new();
    payload.extend_from_slice(APP_DOMAIN_TAG.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(cpu.trim().as_bytes());
    payload.extend_from_slice(board.trim().as_bytes());
    payload.extend_from_slice(disk.trim().as_bytes());

    let digest = sha256(&payload);
    let hex: String = digest[..8].iter().map(|b| format!("{:02X}", b)).collect();
    format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
}

fn license_file_path() -> std::path::PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
    let mut path = std::path::PathBuf::from(base);
    path.push("UniversalNFCBatchStudio");
    let _ = std::fs::create_dir_all(&path);
    path.push("nfc_studio_license.lic");
    path
}

fn decode_base32_128(input: &str) -> Option<[u8; KEY_BYTES]> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    // 128 byte = 1024 bit -> ceil(1024 / 5) = 205 karakter Base32
    if cleaned.len() != 205 {
        return None;
    }

    let mut out = [0u8; KEY_BYTES];
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out_idx = 0;

    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | (val as u32);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            if out_idx < KEY_BYTES {
                out[out_idx] = ((buffer >> bits_left) & 0xFF) as u8;
                out_idx += 1;
            }
        }
    }

    if out_idx == KEY_BYTES {
        Some(out)
    } else {
        None
    }
}

pub fn verify_license_key(hardware_id: &str, key: &str) -> bool {
    const DIGEST_INFO_SHA256: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];

    let Some(sig_bytes) = decode_base32_128(key.trim()) else {
        return false;
    };

    let Some(n) = BigUint::from_hex(license_pubkey::RSA_MODULUS_HEX.trim()) else {
        return false;
    };
    if n.is_zero() {
        return false;
    }

    let s = BigUint::from_be_bytes(&sig_bytes);
    if s >= n {
        return false;
    }

    // Verifikasi RSA publik: m = s^e mod n
    let e = BigUint::from_u64(RSA_EXPONENT);
    let m = s.mod_pow(&e, &n);
    let em = m.to_be_bytes_padded(KEY_BYTES);

    // Bangun ulang blok PKCS#1 v1.5 persis seperti di src/bin/keygen.rs
    let hwid_norm = hardware_id.trim().to_ascii_uppercase();
    let msg = format!("{}:{}", APP_DOMAIN_TAG, hwid_norm);
    let hash = sha256(msg.as_bytes());

    let t_len = DIGEST_INFO_SHA256.len() + hash.len();
    let ps_len = KEY_BYTES - 3 - t_len;

    let mut expected_em = [0u8; KEY_BYTES];
    expected_em[0] = 0x00;
    expected_em[1] = 0x01;
    for b in &mut expected_em[2..2 + ps_len] {
        *b = 0xFF;
    }
    expected_em[2 + ps_len] = 0x00;
    let offset = 3 + ps_len;
    expected_em[offset..offset + DIGEST_INFO_SHA256.len()].copy_from_slice(&DIGEST_INFO_SHA256);
    expected_em[offset + DIGEST_INFO_SHA256.len()..].copy_from_slice(&hash);

    // Constant-time comparison
    let mut diff = 0u8;
    for i in 0..KEY_BYTES {
        diff |= em[i] ^ expected_em[i];
    }
    diff == 0
}

pub fn save_license(key: &str) -> Result<(), String> {
    let path = license_file_path();
    fs::write(path, key.trim()).map_err(|e| format!("Gagal menyimpan lisensi: {}", e))
}

pub fn session_guard_token(hardware_id: &str) -> u64 {
    let Ok(saved_key) = fs::read_to_string(license_file_path()) else {
        return 0;
    };
    if !verify_license_key(hardware_id, &saved_key) {
        return 0;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GUARD:");
    buf.extend_from_slice(hardware_id.trim().as_bytes());
    buf.extend_from_slice(saved_key.trim().as_bytes());
    let digest = sha256(&buf);
    let token = u64::from_le_bytes(digest[0..8].try_into().unwrap_or([1; 8]));
    if token == 0 {
        1
    } else {
        token
    }
}

// ==================== SHA-256 & BIGUINT ====================

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(val: u64) -> Self {
        let mut limbs = Vec::new();
        if val > 0 {
            limbs.push((val & 0xFFFF_FFFF) as u32);
            let hi = (val >> 32) as u32;
            if hi > 0 {
                limbs.push(hi);
            }
        }
        Self { limbs }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity((bytes.len() + 3) / 4);
        for chunk in bytes.rchunks(4) {
            let mut buf = [0u8; 4];
            buf[4 - chunk.len()..].copy_from_slice(chunk);
            limbs.push(u32::from_be_bytes(buf));
        }
        let mut res = Self { limbs };
        res.normalize();
        res
    }

    fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() % 2 != 0 || hex.is_empty() {
            return None;
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        for i in (0..hex.len()).step_by(2) {
            let b = u8::from_str_radix(&hex[i..i + 2], 16).ok()?;
            bytes.push(b);
        }
        Some(Self::from_be_bytes(&bytes))
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, &limb) in self.limbs.iter().enumerate() {
            let bytes = limb.to_be_bytes();
            let base = len.saturating_sub((i + 1) * 4);
            for j in 0..4 {
                if (i * 4 + (3 - j)) < len {
                    out[base + j] = bytes[j];
                }
            }
        }
        out
    }

    fn normalize(&mut self) {
        while matches!(self.limbs.last(), Some(&0)) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        if let Some(&last) = self.limbs.last() {
            (self.limbs.len() - 1) * 32 + (32 - last.leading_zeros() as usize)
        } else {
            0
        }
    }

    fn get_bit(&self, idx: usize) -> bool {
        let limb_idx = idx / 32;
        let bit_idx = idx % 32;
        if limb_idx >= self.limbs.len() {
            false
        } else {
            ((self.limbs[limb_idx] >> bit_idx) & 1) == 1
        }
    }

    fn set_bit(&mut self, idx: usize) {
        let limb_idx = idx / 32;
        let bit_idx = idx % 32;
        if limb_idx >= self.limbs.len() {
            self.limbs.resize(limb_idx + 1, 0);
        }
        self.limbs[limb_idx] |= 1u32 << bit_idx;
    }

    fn shl1(&mut self) {
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow: i64 = 0;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = *other.limbs.get(i).unwrap_or(&0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = (a as u64) * (b as u64) + (out[i + j] as u64) + carry;
                out[i + j] = (prod & 0xFFFF_FFFF) as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        if self < divisor {
            return (Self::zero(), self.clone());
        }
        let bits = self.bit_len();
        let mut q = Self::zero();
        let mut r = Self::zero();
        for bit_idx in (0..bits).rev() {
            r.shl1();
            if self.get_bit(bit_idx) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if &r >= divisor {
                r = r.sub(divisor);
                q.set_bit(bit_idx);
            }
        }
        q.normalize();
        (q, r)
    }

    fn rem(&self, modulus: &Self) -> Self {
        self.div_rem(modulus).1
    }

    fn mod_pow(&self, exp: &Self, modulus: &Self) -> Self {
        let mut base = self.rem(modulus);
        let mut result = Self::from_u64(1);
        let bits = exp.bit_len();
        for bit_idx in 0..bits {
            if exp.get_bit(bit_idx) {
                result = result.mul(&base).rem(modulus);
            }
            base = base.mul(&base).rem(modulus);
        }
        result
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                    match a.cmp(&b) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}