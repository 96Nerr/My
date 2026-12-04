---
title: "Write-up CTF GEMATIK 2026"
description: "Write-up soal Reverse dan Cryptography CTF GEMATIK 2026 oleh tim di gendong dua nopal."
date: 2026-12-04
image: ./banner.jpeg
tags: ["ctf", "gematik", "reverse", "cryptography"]
---

<div style="text-align: center;">

![Logo GEMATIK 2026](./logo.jpg)

Presented by

**Universitas Negeri Semarang**

Tim **di gendong dua nopal**

Naufal Ridho Permana

</div>

---

**Daftar isi**

- [Reverse](#reverse)
  - [GopherMaze](#gophermaze)
  - [GLASSHOUSE](#glasshouse)
  - [SnakeByte](#snakebyte)
  - [Pandora Whitebox](#pandora-whitebox)
- [Cryptography](#cryptography)
  - [Obsidian Matrix](#obsidian-matrix)

## **Reverse** 

### GOPHERMAZE ![][image54] 

Link AI: [https\://share.gemini.google/CAjw1xtNYU8A](https://share.gemini.google/CAjw1xtNYU8A) 

#### Technical Report 

kita cek dulu:  
![][image55]  
Intinya file ini ELF 64-bit x86-64, statically linked (semua library digabung ke satu file) dan not stripped (tabel simbol masih ada, jadi nama fungsi masih kebaca). Entry point-nya 0x470860, ada 6 program header dan 25 section header.

kemudian coba lihat strings nya:

| ❯ strings \-n 6 gophermaze \| head \-80 is\_Bet6w0W5VEF\_j6t-h/VD453NyHZg4UPpkmUds7/58nq5hQpjvmwoZx64dfh/Hy98bApsCsucPt1YdcYe l\$ M9,\$u 8cpu.u P0H9S0 PPH9SP PpH9Sp UUUUUUUUH\! 33333333H\! D\$@I9p \\\$hM9K \\\$hM9K P(H9S(t P H9S ujH S0H9P0u\` 8S8uUH expafH nd 3fH 2-byfH te kfH \\\$hH9H@v\#H v\&H9L\$ r debugCal debugCal debugCalH9 debugCalH9 l819um debugCalH9 84t6H9 runtime. runtime H  error: H /dev/nulH :H9F w 2H+phH L\$HI9Qhu D\$hH98 P\`f9P2tgH \\\$0f9C2u H9X0tO \$H+L\$HH T\$(H+J L\$(H+A \\\$0H9K D\$pH9H D\$0H9H \|\$pH9\\\$ T\$ H+: UUUUUUUUH\! UUUUUUUUH wwwwwwwwH\! wwwwwwwwH f9J2vnH f9s2uFf D\$\$u\$L T\$(M    D L\$0H+Y runtime.H9 QpM9Qhu L9L\$Xt\#H runtime.H9 reflect.H9 D\$\#e+H GODEBUG=H9 GODEBUG=1 I9N0tVH T\$ 9T\$\$ H92t6H9rPt0H rpH92w I9N0tgH \|\$0uFH memprofiL9 lerau(f 9q0s\&H9J T\$PHcR Q8H+Q( H9D\$XA H9D\$XA H9D\$8A L\$0H9A t\$(H9q8H |
| :---- |

Dari strings banyak muncul runtime., reflect., dan GODEBUG=. Itu ciri khas binary Go. Entry point-nya juga bukan langsung main.main, tapi masuk ke runtime Go dulu.

terus karena not stripped jadi bisa kita langsung cari nama fungsinya:  
![][image56]

coba cari juga string flagnya:  
![][image57]  
kalo diperhatiin itu ada 3 yaitu:  
Gematik2026{strings\_lie\_and\_so\_do\_gophers}  
Gematik2026{debugger\_detected\_patch\_me\_first}  
Gematik2026{almost\_right\_but\_still\_a\_decoy\_flag}

tapi ya itu semuanya flag palsu, jadi kita skip.

saya coba cek di ghidra main.main:

| void main::main.main(void) {   bool bVar1;   string s;   io.Writer w;   io.Writer w\_00;   \[\]byte in;   \[\]any a;   \[\]any a\_00;   internal/abi.Type \*local\_28;   undefined \*\*local\_20;   internal/abi.Type \*local\_18;   undefined \*\*local\_10;                        /\* Unresolved local var: string candidate@\[???\] \*/   while (\&stack0x00000000 \<= CURRENT\_G.stackguard0) {     runtime::runtime.morestack\_noctxt();   }   runtime::runtime.GOMAXPROCS((int)runtime.ncpu);   s \= main.readCandidate();   in \= runtime::runtime.stringtoslicebyte((runtime.tmpBuf \*)0x0,(string)s);   bVar1 \= insane.local/gophermaze/internal/core::insane.local/gophermaze/internal/core.Validate                     ((\[\]uint8)in);   if (bVar1) {     local\_18 \= \&string\_\_\_String\_type;     local\_10 \= \&PTR\_DAT\_004f2d70;     w.data \= os.Stdout;     w.tab \= (io.Writer\_itab \*)\&os::\*os.File\_\_implements\_\_io.Writer\_\_itab;     a.len \= 1;     a.array \= (any \*)\&local\_18;     a.cap \= 1;     fmt::fmt.Fprintln(w,a);     return;   }   local\_28 \= \&string\_\_\_String\_type;   local\_20 \= \&PTR\_DAT\_004f2d80;   w\_00.data \= os.Stdout;   w\_00.tab \= (io.Writer\_itab \*)\&os::\*os.File\_\_implements\_\_io.Writer\_\_itab;   a\_00.len \= 1;   a\_00.array \= (any \*)\&local\_28;   a\_00.cap \= 1;   fmt::fmt.Fprintln(w\_00,a\_00);   return; }  |
| :---- |

Intinya main manggil main.readCandidate buat ambil input (dari argv\[1\] atau stdin), lalu manggil core.Validate, dan hasilnya (bool di register AL) dipakai buat milih pesan yg dicetak.

Setelah itu buka core.Validate (0x4a6960). Setelah kita rename variabelnya, logikanya jadi kurang lebih begini:

| bool Validate(byte \*in, long n) {     if (n \!= 0x30)  return false;     // panjang harus tepat 48     if (traced())   return false;     // anti-debug     go decoyNoise(in, 48);            // goroutine umpan, hasilnya dibuang     t   \= transform(in);     tgt \= rebuildTarget();     acc \= 0;     for (i \= 0; i \< 48; i++) { j \= CompareOrder\[i\]; acc \|= t\[j\] ^ tgt\[j\]; }     return acc \== 0; }  |
| :---- |

disitu transform(input) \== rebuildTarget(). Flag asli itu input yg lolos cek ini, bukan string yg tertanam.

abis itu coba decompile byteStage, runVM, finalStage  
objdump \-d gophermaze \--start-address=0x4a5400 \--stop-address=0x4a5b40 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

byteStage(0x4a5400):  
Intinya fungsi ini proses input per byte (index i). Pertama imul 0x3d lalu add 0xa7, jadi kunci k \= i\*61 \+ 167, terus byte-nya di-XOR sama k. Setelah itu ada movabs 0x4924924924924925 \+ sar 1\. Ini pembagian 7\. Kompiler nggak pakai div (lambat), tapi imul dgn konstanta "magic number". Hasilnya rotasi (i mod 7\) \+ 1, nilainya 1..7, dikerjain lewat shl \+ shr \+ or (rotasi kiri 8-bit). Hasil rotasi diganti lewat tabel di 0x57a120 (data.SBox, AES S-box). Posisi tujuannya dihitung pakai movabs 0xaaaaaaaaaaaaaaab \+ sar 5, ini pembagian 48, jadi posisinya (13\*i \+ 17\) mod 48\. Di akhir ada cmp \$0x30 lalu call runtime.panicIndex. Itu bounds check (cek index nggak keluar batas array) dan ngonfirmasi array-nya 48 byte.

runVM(0x4a5560):  
Fungsinya diawali call deriveKeys, hasilnya array 102 kunci 64-bit (dicek cmp 0x66). Lalu 48 byte input dipecah jadi 6 register 64-bit (8 byte per register, little-endian). Setelah itu ada loop yg baca data.Program per 6 byte. PC naik \+6 dan berhenti di cmp 0x240, jadi ada 576/6 \= 96 instruksi. Tiap instruksi kita tulis (op, a, b, c, d, e): a register tujuan, b dan c register sumber, d jumlah rotasi, e index kunci. Semuanya dicek bounds (a,b,c \< 6, e \< 0x66). Sebelum eksekusi opcode, dihitung dulu m \= mix(s\[b\], s\[c\], keys\[e\], e). Argumennya rax=s\[b\], rbx=s\[c\], rcx=keys\[e\], rdi=e. Ada juga H \= e \* 0xc6bc279692b5cc83.

Terus ada tiga cmp ke 0x5c, 0xa3, 0xe1, selain itu masuk cabang default. Rumusnya (semua mod 2^64, k \= keys\[e\]):

| 0x5c : s\[a\] \= rol(s\[a\] \+ m, d) ^ k 0xa3 : s\[a\] \= rol(H ^ m ^ s\[a\], d) \+ k 0xe1 : s\[a\] \= H \+ ( ror(k ^ s\[a\], d) \+ m ) lain : s\[a\] ^= op \* 0x0101010101010101   (nggak pernah kepakai di program ini) |
| :---- |

Di akhir ada loop xor tiap register dgn \[rsp+rax\*8+0x678\]. Karena kunci mulai di 0x378, selisihnya 0x300 \= 96\*8, jadi s\[i\] ^= keys\[96 \+ i\] untuk i \= 0..5.

finalStage(0x4a5920):  
Strukturnya mirip byteStage tapi tanpa SBox, dan angkanya beda. XOR-nya i\*0x71 \+ 0x29 (113 dan 41). Rotasinya (i mod 5\) \+ 1 karena magic number-nya 0xcccccccccccccccd (pembagian 5). Posisi tujuannya (17\*i \+ 5\) mod 48\.

Setelah itu semua coba disassembly mix karena dipanggil di tiap instruksi VM nya:  
objdump \-d gophermaze \--start-address=0x4a5340 \--stop-address=0x4a5400 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

Argumen mix (konvensi Go): a=rax, b=rbx, c=rcx, d=rdi. Rumusnya dari instruksi:  
lea rdx,\[rcx+rax\] → c \+ a  
lea rsi,\[rdi+rdi\*2\] lalu lea rsi,\[rdi+rsi\*2\] → rdi \+ 2\*(3\*rdi) \= 7\*d  
movabs 0x8208208208208209 \+ sar 5 \+ shl 6; sub → mod 63  
rol r10,cl → rol(c \+ a, (7d mod 63\) \+ 1\)  
imul 0xa24baed4963ee407 lalu xor rbx → (K1\*c) ^ b  
lea rsi,\[rdi+rdi\*4\] lalu lea rcx,\[rdi+rsi\*2\] → 11\*d, mod 63 lagi, ror  
add 0x9e3779b97f4a7c15 (konstanta golden ratio), xor a, imul 0xd6e8feb86659fd93

setelah itu coba ambil datanya pakai script python:

| B \= open('gophermaze','rb').read() rd \= lambda va, n: B\[va-0x400000 : va-0x400000+n\] print(rd(0x5797c0,48).hex())    \# Shard0 print(rd(0x579800,48).hex())    \# Shard1 print(rd(0x579840,48).hex())    \# Shard2 print(rd(0x579880,48).hex())    \# CompareOrder print(rd(0x57a120,256).hex())   \# SBox print(rd(0x57a580,0x240).hex()) \# Program  |
| :---- |

inti hasilnya ditemukan:  
Shard0 \= 79bcb4abfe88d301e1867065e2fcfac5fc626edfadb4069f8a424a110d19bbde5d884d02ea3cb0b9244bebe49db184ba  
Shard1 \= f1eb5dfce66c0b2b9bd1c3375b175caf205d7b262a6251897007471563421bb434b12e514689353280198a72dfaf8f53  
Shard2 \= 4dcb300be3221d8cb177f0b4aebfdfffdddb1bb729e28c8c721ce1faaf6240b675569d0d422a7063b054410b091a7184  
CompareOrder \= 15 28 2e 16 03 26 23 01 20 10 02 19 11 2c 06 0c ... (48 byte)  
SBox awal    \= 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76 …

kemudian kita coba bedah deriveKeys, Validate, rebuildTarget, traced

derivekeys(0x4a51e0 \- 0x4a5340):  
objdump \-d gophermaze \--start-address=0x4a51e0 \--stop-address=0x4a5340 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

Intinya ini generator SplitMix64 (PRNG sederhana). Dikenali dari konstanta 0x9e3779b97f4a7c15, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb. Loop-nya 102 kali (cmp \$0x66), dan state berikutnya \= output sebelumnya

kemudian transform da validate:  
objdump \-d gophermaze \--start-address=0x4a5b40 \--stop-address=0x4a5cc0 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'  
objdump \-d gophermaze \--start-address=0x4a6960 \--stop-address=0x4a6be0 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

transform itu tiga call berurutan: byteStage → runVM → finalStage.  
pseudocode validatenya:

| bool Validate(byte \*in, long n) {     if (n \!= 0x30)  return false;     // panjang harus tepat 48     if (traced())   return false;     // anti-debug     go decoyNoise(in, 48);            // goroutine umpan, hasilnya dibuang     t   \= transform(in);     tgt \= rebuildTarget();     acc \= 0;     for (i \= 0; i \< 48; i++) { j \= CompareOrder\[i\]; acc \|= t\[j\] ^ tgt\[j\]; }     return acc \== 0; } |
| :---- |

Jadi syaratnya transform(input) \== rebuildTarget(). CompareOrder cuma ngatur urutan pembandingan. Karena tadi udah dicek permutasi penuh 0..47, semua 48 byte tetap dicek.

terus kita rebuild target (0x4a5cc0 \- 0x4a6180):  
objdump \-d gophermaze \--start-address=0x4a5cc0 \--stop-address=0x4a6960 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

Intinya target dirakit dari 3 shard yang dikirim lewat channel (antrean antar goroutine) oleh 3 goroutine (func1, func2, func3), sedangkan func4 nunggu lalu menutup channel. Tiap pesan bawa nomor shard (0, 1, 2), jadi urutan kedatangan nggak ngaruh.

dan terakhir kita traced dan decoy noise:  
objdump \-d gophermaze \--start-address=0x4a6520 \--stop-address=0x4a6960 \\  
  \-M intel \--no-show-raw-insn \| grep \-v \-E 'int3\|^\$'

traced ada string dengan panjang 0x11 dan 0x10, ada syscall 0x6e, dan loop 7 kali pencarian string. Isi string-nya kita baca dari file:

| rd(0x4cd23d,17)  \# b'/proc/self/status' rd(0x4cceb1,16)  \# b'/proc/%d/cmdline' rd(0x4cbd10,10)  \# b'TracerPid:' \# 7 string pembanding: gdb, lldb, strace, ltrace, radare2, r2, frida |
| :---- |

Syscall 110 di x86-64 itu getppid (ambil pid proses induk). Jadi intinya traced() ngecek dua hal. Pertama baris TracerPid di /proc/self/status: kalau nggak sama dengan 0 berarti lagi di-trace (anti-debug). Kedua, /proc/\<ppid\>/cmdline dicek apakah ada nama gdb, lldb, strace, ltrace, radare2, r2, atau frida. Kalau iya, Validate selalu false walaupun input bener. Itu maksud string debugger\_detected\_patch\_me\_first.

Setelah itu semua saya minta bantuan ai untuk membuatkan solve.py, tapi ternyata masih belum ketemu flagnya. Setelah analisis lagi ada beberapa hal yg salah. Pertama, rotasi di mix pakai 9 \* idx, padahal dari lea di 0x4a5344 sampai 0x4a5348 yg benar 7 \* idx. Kedua, hasil byteStage dan finalStage ditulis ke out\[i\], padahal posisinya diacak ((13i+17) % 48 dan (17i+5) % 48), dan rotasi finalStage harusnya (i % 5\) \+ 1, bukan (i % 7\) \+ 1\. Ketiga, opcode 0xa3 salah rumus, yg ditambah di akhir itu keys\[e\], bukan nilai lama register, dan invers 0xe1 masih NotImplementedError. Keempat, XOR akhir s\[i\] ^= keys\[96 \+ i\] di runVM kelewat. Kelima, keys masih \[0\] \* 102 dan rebuild\_target belum ada, jadi diisi dari hasil disassembly deriveKeys dan rebuildTarget. Setelah semuanya diperbaiki, solver dibalik dari target (finalStage⁻¹ → runVM⁻¹ → byteStage⁻¹) dan hasilnya langsung diuji ke binary asli, jadi bukan cuma lolos round-trip.

Setelah diperbaiki baru ketemu flagnya:  
Flag: Gematik2026{g0\_vm\_m4z3\_4rx\_0p4qu3\_0bfu5c4t3\_x64}

### GLASSHOUSE {#glasshouse}

![][image58]  
Link AI: [https\://chat.deepseek.com/share/dwf5wg9zdic6opeovz](https://chat.deepseek.com/share/dwf5wg9zdic6opeovz)

#### Technical Report {#technical-report-5}

Pertama coba jalankan programnya  
![][image59]  
disitu program meminta untuk input suatu license  
kemudian dicoba recon awal:  
![][image60]  
![][image61]  
disitu ada .glass dan .glassf yg bukan section standar

next kita coba import fungsi libc![][image62]

kita coba cari dulu strings yg bisa didapatkan  
![][image63]  
disitu ada flag palsu, kemudian juga ada 2 pesan gagal yaitu “Acces Denied” dan “The machine woke up in the wrong state”

next kita coba lihat .rodata  
![][image64]

kemudian kita coba ekstrak .glass dan .glassf:  
![][image65]

lalu kita cek hexdump dari headernya  
![][image66]  
disitu bisa kita lihat 7f 47 48 56 4d \= \\x7fGHVM yg berarti magic "Glass-House-VM". dan juga7f 47 48 46 4c 42 \= \\x7fGHFLB magic "Glass-House-FLag-B(lob)".

next saya coba analisis mainnya (FUN\_00101040) di ghidra

| uint FUN\_00101040(void) {   byte bVar1;   sigaction \*psVar2;   int iVar3;   uint uVar4;   FILE \*\_\_stream;   char \*pcVar5;   size\_t sVar6;   ulong uVar7;   long lVar8;   ulong uVar9;   byte \*pbVar10;   byte \*pbVar11;   byte \*pbVar12;   \_\_sigset\_t \*p\_Var13;   byte local\_238 \[32\];   byte local\_218 \[96\];   sigaction local\_1b8;   long local\_118;   short local\_110;   undefined1 local\_10e \[46\];   char local\_e0;   byte local\_df \[199\];      pbVar10 \= local\_238;   psVar2 \= \&local\_1b8;   for (lVar8 \= 0x12; p\_Var13 \= \&psVar2-\>sa\_mask, lVar8 \!= 0; lVar8 \= lVar8 \+ \-1) {     psVar2 \= (sigaction \*)p\_Var13-\>\_\_val;     p\_Var13-\>\_\_val\[0\] \= 0;   }   local\_1b8.\_\_sigaction\_handler.sa\_handler \= FUN\_00101440;   sigemptyset(\&local\_1b8.sa\_mask);   sigaction(10,\&local\_1b8,(sigaction \*)0x0);   \_\_stream \= fopen("/proc/self/status","r");   if (\_\_stream \!= (FILE \*)0x0) {     do {       pcVar5 \= fgets((char \*)\&local\_118,0x100,\_\_stream);       if (pcVar5 \== (char \*)0x0) {         fclose(\_\_stream);         goto LAB\_0010131b;       }     } while ((local\_118 \!= 0x6950726563617254) \|\| (local\_110 \!= 0x3a64));     iVar3 \= \_\_isoc23\_strtol(local\_10e,0,10);     fclose(\_\_stream);     if (iVar3 \!= 0\) {       DAT\_0010503c \= 0x5a;       goto LAB\_00101126;     }   } LAB\_0010131b:   DAT\_0010503c \= 0; LAB\_00101126:   puts("GLASSHOUSE // license terminal");   fwrite("license\> ",1,9,stdout);   fflush(stdout);   pcVar5 \= fgets((char \*)local\_238,0x80,stdin);   if (pcVar5 \!= (char \*)0x0) {     sVar6 \= strcspn((char \*)local\_238,"\\r\\n");     local\_238\[sVar6\] \= 0;     iVar3 \= FUN\_00101650(local\_238);     if (iVar3 \!= 0\) {       return 0;     }     sVar6 \= strlen((char \*)local\_238);     if (sVar6 \== 0x20) {       DAT\_00105010 \= 0x13579bdf;       uVar4 \= FUN\_00101710(local\_238);       if (uVar4 \!= 0\) {         uVar9 \= 0xcbf29ce484222325;         do {           bVar1 \= \*pbVar10;           pbVar10 \= pbVar10 \+ 1;           uVar9 \= ((bVar1 ^ uVar9) \* 0x80000000d980 \| (bVar1 ^ uVar9) \* 0x100000001b3 \>\> 0x39) ^                   0x9e3779b97f4a7c15;         } while (local\_218 \!= pbVar10);         uVar9 \= (ulong)DAT\_0010503c \<\< 0x20 ^ uVar9;         pbVar10 \= \&DAT\_0010210c;         pbVar11 \= (byte \*)\&local\_118;         do {           pbVar12 \= pbVar11 \+ 1;           uVar9 \= uVar9 ^ uVar9 \<\< 0xd;           uVar7 \= uVar9 ^ uVar9 \>\> 7;           uVar9 \= uVar7 ^ uVar7 \<\< 0x11;           \*pbVar11 \= \*pbVar10 ^ (byte)uVar7;           pbVar10 \= pbVar10 \+ 1;           pbVar11 \= pbVar12;         } while (local\_df \!= pbVar12);         local\_df\[0\] \= 0;         iVar3 \= strncmp((char \*)\&local\_118,"Gematik2026{",0xc);         if ((iVar3 \== 0\) && (local\_e0 \== '}')) {           puts((char \*)\&local\_118);         }         else {           puts("The machine woke up in the wrong state.");           uVar4 \= 0;         }         return uVar4 ^ 1;       }     }     puts("Access denied.");   }   return 1; }  |
| :---- |

saya tanya ai untuk alur dari main, intinya itu pertama melakukan setup signal handler untuk sinyal SIGUSR1 \= 10 yg kemungkinan anti-debug. setelah itu cek TracerPid (Anti-Debug) jika TracerPid tidak sama dengan 0 berarti itu sedang di-debug. setelah itu melakukan input license dan dilakukan validasi awal (panjang input harus tepat 32 karakter dan ada 2 fungsi validasi tambahan yaitu FUN\_00101650 dan FUN\_00101710). Setelah itu dilakukan hash \+ dekripsi flag dengan FNV-1a-like hash (dengan konstanta golden ratio 0x9e3779b97f4a7c15) atas 32 byte input yg menjadi kunci. kemudian XOR stream cipher mendekripsi menjadi flag. 

next kita coba cek 2 fungsi validasi itu

| undefined8 FUN\_00101650(byte \*param\_1) {   byte \*pbVar1;   byte bVar2;   size\_t sVar3;   ulong uVar4;      sVar3 \= strlen((char \*)param\_1);   if (sVar3 \!= 0\) {     uVar4 \= 0xcbf29ce484222325;     pbVar1 \= param\_1 \+ sVar3;     do {       bVar2 \= \*param\_1;       param\_1 \= param\_1 \+ 1;       uVar4 \= ((bVar2 ^ uVar4) \* 0x80000000d980 \| (bVar2 ^ uVar4) \* 0x100000001b3 \>\> 0x39) ^               0x9e3779b97f4a7c15;     } while (pbVar1 \!= param\_1);     if ((sVar3 \== 0x20) && (uVar4 \== 0x77fca22557bc0373)) {       puts("Correct\! Gematik2026{y0u\_r3v3r53d\_th3\_wr0ng\_m4ch1n3}");       return 1;     }   }   return 0; }  |
| :---- |

 disitu keliatan ada string flag palsu berarti ini fungsi yg salah coba kita cek fungsi yg satunya

| bool FUN\_00101710(long param\_1) {   ulong \*puVar1;   ushort uVar2;   ushort uVar3;   ushort uVar4;   ushort uVar5;   short sVar6;   short sVar7;   short sVar8;   short sVar9;   ushort uVar10;   ushort uVar11;   ushort uVar12;   ushort uVar13;   short sVar14;   short sVar15;   short sVar16;   short sVar17;   undefined1 auVar18 \[16\];   undefined1 auVar19 \[16\];   undefined1 auVar20 \[16\];   undefined1 auVar21 \[16\];   undefined1 auVar22 \[16\];   undefined1 auVar23 \[16\];   char cVar24;   byte bVar25;   uint uVar26;   undefined8 \*puVar27;   byte \*pbVar28;   byte \*pbVar29;   ulong uVar30;   long lVar31;   undefined8 \*puVar32;   byte \*pbVar33;   ulong uVar34;   bool bVar35;   int iVar36;   int iVar50;   undefined2 uVar51;   undefined2 uVar52;   undefined1 auVar38 \[16\];   undefined1 auVar42 \[16\];   undefined1 auVar46 \[16\];   undefined1 auVar49 \[16\];   undefined1 auVar53 \[16\];   undefined1 auVar57 \[16\];   undefined1 auVar61 \[16\];   undefined1 auVar64 \[16\];   undefined1 auVar66 \[16\];   int iVar67;   undefined2 uVar68;   undefined2 uVar69;   int iVar70;   undefined2 uVar71;   int iVar72;   int iVar73;   undefined1 local\_2a8 \[16\];   undefined1 local\_298 \[16\];   undefined1 local\_288 \[16\];   undefined1 local\_278 \[16\];   undefined1 local\_268 \[16\];   ulong local\_258;   undefined8 uStack\_250;   undefined8 local\_248;   undefined8 \*local\_240;   void \*local\_238;   undefined \*local\_230;   undefined8 local\_228;   long local\_220;   undefined4 local\_218;   undefined4 uStack\_214;   undefined4 uStack\_210;   undefined4 uStack\_20c;   undefined4 local\_208;   undefined4 uStack\_204;   undefined4 uStack\_200;   undefined4 uStack\_1fc;   undefined4 local\_1f8;   undefined4 uStack\_1f4;   undefined4 uStack\_1f0;   undefined4 uStack\_1ec;   undefined4 local\_1e8;   undefined4 uStack\_1e4;   undefined4 uStack\_1e0;   undefined4 uStack\_1dc;   undefined4 local\_1d8;   undefined4 uStack\_1d4;   undefined4 uStack\_1d0;   undefined4 uStack\_1cc;   undefined4 local\_1c8;   undefined4 uStack\_1c4;   undefined4 uStack\_1c0;   undefined4 uStack\_1bc;   undefined4 local\_1b8;   undefined4 uStack\_1b4;   undefined4 uStack\_1b0;   undefined4 uStack\_1ac;   undefined4 local\_1a8;   undefined4 uStack\_1a4;   undefined4 uStack\_1a0;   undefined4 uStack\_19c;   undefined4 local\_198;   undefined4 uStack\_194;   undefined4 uStack\_190;   undefined4 uStack\_18c;   undefined4 local\_188;   undefined4 uStack\_184;   undefined4 uStack\_180;   undefined4 uStack\_17c;   undefined4 local\_178;   undefined4 uStack\_174;   undefined4 uStack\_170;   undefined4 uStack\_16c;   undefined4 local\_168;   undefined4 uStack\_164;   undefined4 uStack\_160;   undefined4 uStack\_15c;   undefined4 local\_158;   undefined4 uStack\_154;   undefined4 uStack\_150;   undefined4 uStack\_14c;   undefined4 local\_148;   undefined4 uStack\_144;   undefined4 uStack\_140;   undefined4 uStack\_13c;   undefined4 local\_138;   undefined4 uStack\_134;   undefined4 uStack\_130;   undefined4 uStack\_12c;   undefined4 local\_128;   undefined4 uStack\_124;   undefined4 uStack\_120;   undefined4 uStack\_11c;   byte local\_118 \[256\];   undefined1 auVar37 \[12\];   undefined1 auVar39 \[16\];   undefined1 auVar43 \[16\];   undefined1 auVar40 \[16\];   undefined1 auVar44 \[16\];   undefined1 auVar47 \[16\];   undefined1 auVar41 \[16\];   undefined1 auVar45 \[16\];   undefined1 auVar48 \[16\];   undefined1 auVar54 \[16\];   undefined1 auVar58 \[16\];   undefined1 auVar55 \[16\];   undefined1 auVar59 \[16\];   undefined1 auVar62 \[16\];   undefined1 auVar56 \[16\];   undefined1 auVar60 \[16\];   undefined1 auVar63 \[16\];   undefined2 uVar65;      bVar25 \= 0;   local\_2a8 \= (undefined1  \[16\])0x0;   local\_298 \= (undefined1  \[16\])0x0;   local\_288 \= (undefined1  \[16\])0x0;   local\_278 \= (undefined1  \[16\])0x0;   local\_268 \= (undefined1  \[16\])0x0;   puVar27 \= malloc(0xd34);   local\_240 \= puVar27;   local\_238 \= calloc(0x24,1);   if ((puVar27 \== (undefined8 \*)0x0) \|\| (local\_238 \== (void \*)0x0)) {                     /\* WARNING: Subroutine does not return \*/     exit(2);   }   puVar32 \= \&DAT\_00102200;   for (lVar31 \= 0x1a6; auVar66 \= \_DAT\_001020d0, lVar31 \!= 0; lVar31 \= lVar31 \+ \-1) {     \*puVar27 \= \*puVar32;     puVar32 \= puVar32 \+ (ulong)bVar25 \* \-2 \+ 1;     puVar27 \= puVar27 \+ (ulong)bVar25 \* \-2 \+ 1;   }   local\_220 \= param\_1;   pbVar33 \= local\_118;   local\_248 \= 0x24;   local\_258 \= 0xd34;   uStack\_250 \= 0x60;   \*(undefined4 \*)puVar27 \= \*(undefined4 \*)puVar32;   local\_230 \= \&DAT\_00102170;   local\_228 \= 0xc0dec0de6c617373;   pbVar28 \= pbVar33;   do {     pbVar29 \= pbVar28 \+ 0x10;     iVar67 \= auVar66.\_0\_4\_;     iVar70 \= auVar66.\_4\_4\_;     iVar72 \= auVar66.\_8\_4\_;     iVar73 \= auVar66.\_12\_4\_;     auVar56.\_0\_12\_ \= auVar66.\_0\_12\_;     auVar56.\_12\_2\_ \= auVar66.\_6\_2\_;     auVar56.\_14\_2\_ \= (short)((uint)(iVar70 \+ 4\) \>\> 0x10);     auVar55.\_12\_4\_ \= auVar56.\_12\_4\_;     auVar55.\_0\_10\_ \= auVar66.\_0\_10\_;     uVar69 \= (undefined2)(iVar70 \+ 4);     auVar55.\_10\_2\_ \= uVar69;     uVar65 \= auVar66.\_4\_2\_;     auVar54.\_10\_6\_ \= auVar55.\_10\_6\_;     auVar54.\_0\_8\_ \= auVar66.\_0\_8\_;     auVar54.\_8\_2\_ \= uVar65;     uVar68 \= (undefined2)((uint)(iVar67 \+ 4\) \>\> 0x10);     auVar20.\_2\_8\_ \= auVar54.\_8\_8\_;     auVar20.\_0\_2\_ \= uVar68;     auVar20.\_10\_6\_ \= 0;     auVar64.\_0\_2\_ \= auVar66.\_0\_2\_;     auVar53.\_12\_4\_ \= 0;     auVar53.\_0\_12\_ \= SUB1612(auVar20 \<\< 0x30,4);     auVar53 \= auVar53 \<\< 0x20;     uVar51 \= auVar66.\_8\_2\_;     uVar71 \= (undefined2)(iVar72 \+ 4);     uVar52 \= auVar66.\_12\_2\_;     auVar60.\_0\_12\_ \= auVar53.\_0\_12\_;     auVar60.\_12\_2\_ \= uVar68;     auVar60.\_14\_2\_ \= (short)((uint)(iVar72 \+ 4\) \>\> 0x10);     auVar59.\_12\_4\_ \= auVar60.\_12\_4\_;     auVar59.\_0\_10\_ \= auVar53.\_0\_10\_;     auVar59.\_10\_2\_ \= auVar66.\_10\_2\_;     auVar58.\_10\_6\_ \= auVar59.\_10\_6\_;     auVar58.\_0\_8\_ \= auVar53.\_0\_8\_;     auVar58.\_8\_2\_ \= auVar66.\_2\_2\_;     auVar21.\_2\_8\_ \= auVar58.\_8\_8\_;     auVar21.\_0\_2\_ \= uVar71;     auVar21.\_10\_6\_ \= 0;     auVar57.\_12\_4\_ \= 0;     auVar57.\_0\_12\_ \= SUB1612(auVar21 \<\< 0x30,4);     auVar57 \= auVar57 \<\< 0x20;     auVar66.\_0\_4\_ \= iVar67 \+ 0x10;     auVar66.\_4\_4\_ \= iVar70 \+ 0x10;     auVar66.\_8\_4\_ \= iVar72 \+ 0x10;     auVar66.\_12\_4\_ \= iVar73 \+ 0x10;     iVar36 \= iVar67 \+ 8;     iVar50 \= iVar70 \+ 8;     auVar37.\_0\_8\_ \= CONCAT44(iVar50,iVar36);     auVar37.\_8\_4\_ \= iVar72 \+ 8;     auVar63.\_0\_12\_ \= auVar57.\_0\_12\_;     auVar63.\_12\_2\_ \= uVar71;     auVar63.\_14\_2\_ \= (short)(iVar73 \+ 4);     auVar62.\_12\_4\_ \= auVar63.\_12\_4\_;     auVar62.\_0\_10\_ \= auVar57.\_0\_10\_;     auVar62.\_10\_2\_ \= uVar69;     auVar61.\_10\_6\_ \= auVar62.\_10\_6\_;     auVar61.\_0\_8\_ \= auVar57.\_0\_8\_;     auVar61.\_8\_2\_ \= (short)(iVar67 \+ 4);     auVar64.\_8\_8\_ \= auVar61.\_8\_8\_;     auVar64.\_6\_2\_ \= uVar52;     auVar64.\_4\_2\_ \= uVar51;     auVar64.\_2\_2\_ \= uVar65;     auVar41.\_12\_2\_ \= (short)((uint)iVar50 \>\> 0x10);     auVar41.\_0\_12\_ \= auVar37;     auVar41.\_14\_2\_ \= (short)((uint)(iVar70 \+ 0xc) \>\> 0x10);     auVar40.\_12\_4\_ \= auVar41.\_12\_4\_;     auVar40.\_0\_10\_ \= auVar37.\_0\_10\_;     uVar52 \= (undefined2)(iVar70 \+ 0xc);     auVar40.\_10\_2\_ \= uVar52;     auVar39.\_10\_6\_ \= auVar40.\_10\_6\_;     auVar39.\_8\_2\_ \= (short)iVar50;     auVar39.\_0\_8\_ \= auVar37.\_0\_8\_;     uVar51 \= (undefined2)((uint)(iVar67 \+ 0xc) \>\> 0x10);     auVar22.\_2\_8\_ \= auVar39.\_8\_8\_;     auVar22.\_0\_2\_ \= uVar51;     auVar22.\_10\_6\_ \= 0;     auVar49.\_0\_2\_ \= (undefined2)iVar36;     auVar38.\_12\_4\_ \= 0;     auVar38.\_0\_12\_ \= SUB1612(auVar22 \<\< 0x30,4);     auVar38 \= auVar38 \<\< 0x20;     auVar18.\_8\_2\_ \= 0xff;     auVar18.\_0\_8\_ \= 0xff00ff00ff00ff;     auVar18.\_10\_2\_ \= 0xff;     auVar18.\_12\_2\_ \= 0xff;     auVar18.\_14\_2\_ \= 0xff;     auVar64 \= auVar64 & auVar18;     uVar65 \= (undefined2)(iVar72 \+ 0xc);     auVar45.\_0\_12\_ \= auVar38.\_0\_12\_;     auVar45.\_12\_2\_ \= uVar51;     auVar45.\_14\_2\_ \= (short)((uint)(iVar72 \+ 0xc) \>\> 0x10);     auVar44.\_12\_4\_ \= auVar45.\_12\_4\_;     auVar44.\_0\_10\_ \= auVar38.\_0\_10\_;     auVar44.\_10\_2\_ \= (short)((uint)auVar37.\_8\_4\_ \>\> 0x10);     auVar43.\_10\_6\_ \= auVar44.\_10\_6\_;     auVar43.\_0\_8\_ \= auVar38.\_0\_8\_;     auVar43.\_8\_2\_ \= (short)((uint)iVar36 \>\> 0x10);     auVar23.\_2\_8\_ \= auVar43.\_8\_8\_;     auVar23.\_0\_2\_ \= uVar65;     auVar23.\_10\_6\_ \= 0;     auVar42.\_12\_4\_ \= 0;     auVar42.\_0\_12\_ \= SUB1612(auVar23 \<\< 0x30,4);     auVar42 \= auVar42 \<\< 0x20;     auVar48.\_0\_12\_ \= auVar42.\_0\_12\_;     auVar48.\_12\_2\_ \= uVar65;     auVar48.\_14\_2\_ \= (short)(iVar73 \+ 0xc);     auVar47.\_12\_4\_ \= auVar48.\_12\_4\_;     auVar47.\_0\_10\_ \= auVar42.\_0\_10\_;     auVar47.\_10\_2\_ \= uVar52;     auVar46.\_10\_6\_ \= auVar47.\_10\_6\_;     auVar46.\_0\_8\_ \= auVar42.\_0\_8\_;     auVar46.\_8\_2\_ \= (short)(iVar67 \+ 0xc);     auVar49.\_8\_8\_ \= auVar46.\_8\_8\_;     auVar49.\_6\_2\_ \= (short)(iVar73 \+ 8);     auVar49.\_4\_2\_ \= (short)auVar37.\_8\_4\_;     auVar49.\_2\_2\_ \= (short)iVar50;     auVar19.\_8\_2\_ \= 0xff;     auVar19.\_0\_8\_ \= 0xff00ff00ff00ff;     auVar19.\_10\_2\_ \= 0xff;     auVar19.\_12\_2\_ \= 0xff;     auVar19.\_14\_2\_ \= 0xff;     auVar49 \= auVar49 & auVar19;     uVar2 \= auVar64.\_0\_2\_;     uVar3 \= auVar64.\_2\_2\_;     uVar4 \= auVar64.\_4\_2\_;     uVar5 \= auVar64.\_6\_2\_;     sVar6 \= auVar64.\_8\_2\_;     sVar7 \= auVar64.\_10\_2\_;     sVar8 \= auVar64.\_12\_2\_;     sVar9 \= auVar64.\_14\_2\_;     uVar10 \= auVar49.\_0\_2\_;     uVar11 \= auVar49.\_2\_2\_;     uVar12 \= auVar49.\_4\_2\_;     uVar13 \= auVar49.\_6\_2\_;     sVar14 \= auVar49.\_8\_2\_;     sVar15 \= auVar49.\_10\_2\_;     sVar16 \= auVar49.\_12\_2\_;     sVar17 \= auVar49.\_14\_2\_;     \*pbVar28 \= (uVar2 \!= 0\) \* (uVar2 \< 0x100) \* auVar64\[0\] \- (0xff \< uVar2);     pbVar28\[1\] \= (uVar3 \!= 0\) \* (uVar3 \< 0x100) \* auVar64\[2\] \- (0xff \< uVar3);     pbVar28\[2\] \= (uVar4 \!= 0\) \* (uVar4 \< 0x100) \* auVar64\[4\] \- (0xff \< uVar4);     pbVar28\[3\] \= (uVar5 \!= 0\) \* (uVar5 \< 0x100) \* auVar64\[6\] \- (0xff \< uVar5);     pbVar28\[4\] \= (0 \< sVar6) \* (sVar6 \< 0x100) \* auVar64\[8\] \- (0xff \< sVar6);     pbVar28\[5\] \= (0 \< sVar7) \* (sVar7 \< 0x100) \* auVar64\[10\] \- (0xff \< sVar7);     pbVar28\[6\] \= (0 \< sVar8) \* (sVar8 \< 0x100) \* auVar64\[0xc\] \- (0xff \< sVar8);     pbVar28\[7\] \= (0 \< sVar9) \* (sVar9 \< 0x100) \* auVar64\[0xe\] \- (0xff \< sVar9);     pbVar28\[8\] \= (uVar10 \!= 0\) \* (uVar10 \< 0x100) \* auVar49\[0\] \- (0xff \< uVar10);     pbVar28\[9\] \= (uVar11 \!= 0\) \* (uVar11 \< 0x100) \* auVar49\[2\] \- (0xff \< uVar11);     pbVar28\[10\] \= (uVar12 \!= 0\) \* (uVar12 \< 0x100) \* auVar49\[4\] \- (0xff \< uVar12);     pbVar28\[0xb\] \= (uVar13 \!= 0\) \* (uVar13 \< 0x100) \* auVar49\[6\] \- (0xff \< uVar13);     pbVar28\[0xc\] \= (0 \< sVar14) \* (sVar14 \< 0x100) \* auVar49\[8\] \- (0xff \< sVar14);     pbVar28\[0xd\] \= (0 \< sVar15) \* (sVar15 \< 0x100) \* auVar49\[10\] \- (0xff \< sVar15);     pbVar28\[0xe\] \= (0 \< sVar16) \* (sVar16 \< 0x100) \* auVar49\[0xc\] \- (0xff \< sVar16);     pbVar28\[0xf\] \= (0 \< sVar17) \* (sVar17 \< 0x100) \* auVar49\[0xe\] \- (0xff \< sVar17);     pbVar28 \= pbVar29;   } while (pbVar29 \!= \&stack0xffffffffffffffe8);   uVar26 \= 0x6c617373;   pbVar28 \= local\_118 \+ 0xff;   do {     bVar25 \= \*pbVar28;     pbVar29 \= pbVar28 \+ \-1;     uVar26 \= uVar26 \<\< 0xd ^ uVar26;     uVar26 \= uVar26 ^ uVar26 \>\> 0x11;     uVar26 \= uVar26 \<\< 5 ^ uVar26;     uVar30 \= (ulong)uVar26 % (ulong)(uint)((0x100 \- (int)(local\_118 \+ 0xff)) \+ (int)pbVar28);     \*pbVar28 \= local\_118\[uVar30\];     local\_118\[uVar30\] \= bVar25;     pbVar28 \= pbVar29;   } while (pbVar29 \!= pbVar33);   iVar36 \= 0;   local\_218 \= 0xffffffff;   uStack\_214 \= 0xffffffff;   uStack\_210 \= 0xffffffff;   uStack\_20c \= 0xffffffff;   local\_208 \= 0xffffffff;   uStack\_204 \= 0xffffffff;   uStack\_200 \= 0xffffffff;   uStack\_1fc \= 0xffffffff;   local\_1f8 \= 0xffffffff;   uStack\_1f4 \= 0xffffffff;   uStack\_1f0 \= 0xffffffff;   uStack\_1ec \= 0xffffffff;   local\_1e8 \= 0xffffffff;   uStack\_1e4 \= 0xffffffff;   uStack\_1e0 \= 0xffffffff;   uStack\_1dc \= 0xffffffff;   local\_1d8 \= 0xffffffff;   uStack\_1d4 \= 0xffffffff;   uStack\_1d0 \= 0xffffffff;   uStack\_1cc \= 0xffffffff;   local\_1c8 \= 0xffffffff;   uStack\_1c4 \= 0xffffffff;   uStack\_1c0 \= 0xffffffff;   uStack\_1bc \= 0xffffffff;   local\_1b8 \= 0xffffffff;   uStack\_1b4 \= 0xffffffff;   uStack\_1b0 \= 0xffffffff;   uStack\_1ac \= 0xffffffff;   local\_1a8 \= 0xffffffff;   uStack\_1a4 \= 0xffffffff;   uStack\_1a0 \= 0xffffffff;   uStack\_19c \= 0xffffffff;   local\_198 \= 0xffffffff;   uStack\_194 \= 0xffffffff;   uStack\_190 \= 0xffffffff;   uStack\_18c \= 0xffffffff;   local\_188 \= 0xffffffff;   uStack\_184 \= 0xffffffff;   uStack\_180 \= 0xffffffff;   uStack\_17c \= 0xffffffff;   local\_178 \= 0xffffffff;   uStack\_174 \= 0xffffffff;   uStack\_170 \= 0xffffffff;   uStack\_16c \= 0xffffffff;   local\_168 \= 0xffffffff;   uStack\_164 \= 0xffffffff;   uStack\_160 \= 0xffffffff;   uStack\_15c \= 0xffffffff;   local\_158 \= 0xffffffff;   uStack\_154 \= 0xffffffff;   uStack\_150 \= 0xffffffff;   uStack\_14c \= 0xffffffff;   local\_148 \= 0xffffffff;   uStack\_144 \= 0xffffffff;   uStack\_140 \= 0xffffffff;   uStack\_13c \= 0xffffffff;   local\_138 \= 0xffffffff;   uStack\_134 \= 0xffffffff;   uStack\_130 \= 0xffffffff;   uStack\_12c \= 0xffffffff;   local\_128 \= 0xffffffff;   uStack\_124 \= 0xffffffff;   uStack\_120 \= 0xffffffff;   uStack\_11c \= 0xffffffff;   do {     bVar25 \= \*pbVar33;     pbVar33 \= pbVar33 \+ 1;     \*(char \*)((long)\&local\_218 \+ (ulong)bVar25) \= (char)iVar36;     iVar36 \= iVar36 \+ 1;   } while (iVar36 \!= 0x14);   bVar25 \= FUN\_00101480(local\_2a8);   switch(\*(undefined1 \*)((long)\&local\_218 \+ (ulong)bVar25)) {   case 0: switchD\_001019da\_caseD\_0:     bVar35 \= false;     if (local\_268\[1\] \!= '\\0') {       bVar35 \= local\_268\[2\] \== '\\0';     }     free(local\_240);     free(local\_238);     break;   case 1: switchD\_001019da\_caseD\_1:     bVar25 \= FUN\_00101480(local\_2a8);     uVar30 \= (ulong)bVar25;     bVar25 \= FUN\_00101480();     if (((byte)uVar30 \< 8\) && (bVar25 \< 0x20)) {       \*(ulong \*)(local\_2a8 \+ uVar30 \* 8\) \= (ulong)\*(byte \*)(param\_1 \+ (ulong)bVar25);       if (local\_268\[2\] \== '\\0') { LAB\_00101a60:         if ((ulong)local\_268.\_8\_8\_ \< local\_258) { LAB\_00101a6c:           bVar25 \= FUN\_00101480();           switch(\*(undefined1 \*)((long)\&local\_218 \+ (ulong)bVar25)) {           case 0:             goto switchD\_001019da\_caseD\_0;           case 1:             goto switchD\_001019da\_caseD\_1;           case 2:             goto switchD\_001019da\_caseD\_2;           case 3:             goto switchD\_001019da\_caseD\_3;           case 4:             goto switchD\_001019da\_caseD\_4;           case 5:             goto switchD\_001019da\_caseD\_5;           case 6: switchD\_001019da\_caseD\_6:             bVar25 \= FUN\_00101480(local\_2a8);             uVar30 \= (ulong)bVar25;             bVar25 \= FUN\_00101480();             if ((byte)uVar30 \< 8\) {               \*(ulong \*)(local\_2a8 \+ uVar30 \* 8\) \=                    (ulong)(byte)(local\_2a8\[uVar30 \* 8\] \<\< (bVar25 & 7\) \|                                 (byte)local\_2a8\[uVar30 \* 8\] \>\> 8 \- (bVar25 & 7));               auVar66 \= local\_268;               cVar24 \= local\_268\[2\];               goto joined\_r0x00101b9f;             }             goto switchD\_001019da\_caseD\_b;           case 7:             goto switchD\_001019da\_caseD\_7;           case 8:             goto switchD\_001019da\_caseD\_8;           case 9: switchD\_001019da\_caseD\_9:             iVar36 \= FUN\_001015e0(local\_2a8);             auVar66 \= local\_268;             if (local\_268\[0\] \== '\\0') {               uVar30 \= (long)iVar36 \+ local\_268.\_8\_8\_;               if ((-1 \< (long)uVar30) && (uVar30 \< local\_258)) {                 local\_268.\_8\_8\_ \= uVar30;                 auVar18 \= local\_268;                 local\_268\[2\] \= auVar66\[2\];                 cVar24 \= local\_268\[2\];                 goto joined\_r0x00101bd0;               }               goto switchD\_001019da\_caseD\_b;             }             break;           case 10: switchD\_001019da\_caseD\_a:             iVar36 \= FUN\_001015e0(local\_2a8);             auVar66 \= local\_268;             uVar30 \= (long)iVar36 \+ local\_268.\_8\_8\_;             if (((long)uVar30 \< 0\) \|\| (local\_258 \<= uVar30)) goto switchD\_001019da\_caseD\_b;             local\_268.\_8\_8\_ \= uVar30;             auVar18 \= local\_268;             local\_268\[2\] \= auVar66\[2\];             cVar24 \= local\_268\[2\]; joined\_r0x00101bd0:             local\_268 \= auVar18;             if (cVar24 \!= '\\0') goto switchD\_001019da\_caseD\_b;             goto LAB\_00101a6c;           default:             goto switchD\_001019da\_caseD\_b;           case 0xc: switchD\_001019da\_caseD\_c:             auVar18 \= local\_268;             local\_268\[1\] \= 1;             auVar66 \= local\_268;             local\_268\[2\] \= auVar18\[2\];             cVar24 \= local\_268\[2\]; joined\_r0x00101b9f:             local\_268 \= auVar66;             if (cVar24 \== '\\0') goto LAB\_00101b7b;             goto switchD\_001019da\_caseD\_b;           case 0xd: switchD\_001019da\_caseD\_d:             break;           case 0xe: switchD\_001019da\_caseD\_e:             bVar25 \= FUN\_00101480(local\_2a8);             DAT\_00105040 \= (uint)bVar25;             raise(10);             break;           case 0xf:             goto switchD\_001019da\_caseD\_f;           case 0x10:             goto switchD\_001019da\_caseD\_10;           case 0x11:             goto switchD\_001019da\_caseD\_11;           case 0x12:             goto switchD\_001019da\_caseD\_12;           case 0x13:             goto switchD\_001019da\_caseD\_13;           }           if (local\_268\[2\] \!= '\\0') goto switchD\_001019da\_caseD\_b; LAB\_00101b7b:           if (local\_258 \<= (ulong)local\_268.\_8\_8\_) goto switchD\_001019da\_caseD\_b;           goto LAB\_00101a6c;         }       }     }   default: switchD\_001019da\_caseD\_b:     free(local\_240);     free(local\_238);     bVar35 \= false;     break;   case 2:     goto switchD\_001019da\_caseD\_2;   case 3:     goto switchD\_001019da\_caseD\_3;   case 4:     goto switchD\_001019da\_caseD\_4;   case 5:     goto switchD\_001019da\_caseD\_5;   case 6:     goto switchD\_001019da\_caseD\_6;   case 7:     goto switchD\_001019da\_caseD\_7;   case 8:     goto switchD\_001019da\_caseD\_8;   case 9:     goto switchD\_001019da\_caseD\_9;   case 10:     goto switchD\_001019da\_caseD\_a;   case 0xc:     goto switchD\_001019da\_caseD\_c;   case 0xd:     goto switchD\_001019da\_caseD\_d;   case 0xe:     goto switchD\_001019da\_caseD\_e;   case 0xf:     goto switchD\_001019da\_caseD\_f;   case 0x10:     goto switchD\_001019da\_caseD\_10;   case 0x11:     goto switchD\_001019da\_caseD\_11;   case 0x12:     goto switchD\_001019da\_caseD\_12;   case 0x13:     goto switchD\_001019da\_caseD\_13;   }   return bVar35; switchD\_001019da\_caseD\_13:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   bVar25 \= FUN\_00101480();   if (7 \< (byte)uVar30) goto switchD\_001019da\_caseD\_b;   puVar1 \= (ulong \*)(local\_2a8 \+ uVar30 \* 8);   \*puVar1 \= \*puVar1 \<\< (bVar25 & 0x3f) \| \*puVar1 \>\> 0x40 \- (bVar25 & 0x3f); LAB\_001019fc:   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_12:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   bVar25 \= FUN\_00101480();   if (7 \< (byte)((byte)uVar30 \| bVar25)) goto switchD\_001019da\_caseD\_b;   \*(undefined8 \*)(local\_2a8 \+ uVar30 \* 8\) \= \*(undefined8 \*)(local\_2a8 \+ (ulong)bVar25 \* 8);   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_11:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   bVar25 \= FUN\_00101480();   if (7 \< (byte)((byte)uVar30 \| bVar25)) goto switchD\_001019da\_caseD\_b;   \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \=        \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \+ \*(long \*)(local\_2a8 \+ (ulong)bVar25 \* 8);   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_10:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   bVar25 \= FUN\_00101480();   if (7 \< (byte)((byte)uVar30 \| bVar25)) goto switchD\_001019da\_caseD\_b;   \*(ulong \*)(local\_2a8 \+ uVar30 \* 8\) \=        \*(ulong \*)(local\_2a8 \+ uVar30 \* 8\) ^ \*(ulong \*)(local\_2a8 \+ (ulong)bVar25 \* 8);   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_f:   iVar36 \= FUN\_001015e0(local\_2a8);   if (DAT\_00105010 \!= iVar36) goto switchD\_001019da\_caseD\_b;   goto LAB\_001019fc; switchD\_001019da\_caseD\_8:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   lVar31 \= FUN\_00101610();   auVar18 \= local\_268;   if (7 \< (byte)uVar30) goto switchD\_001019da\_caseD\_b;   local\_268\[0\] \= \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \== lVar31;   auVar66 \= local\_268;   local\_268\[2\] \= auVar18\[2\];   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_7:   bVar25 \= FUN\_00101480(local\_2a8);   uVar34 \= (ulong)bVar25;   uVar30 \= FUN\_00101610();   if (7 \< (byte)uVar34) goto switchD\_001019da\_caseD\_b;   \*(ulong \*)(local\_2a8 \+ uVar34 \* 8\) \= \*(ulong \*)(local\_2a8 \+ uVar34 \* 8\) & uVar30;   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_5:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   lVar31 \= FUN\_00101610();   if (7 \< (byte)uVar30) goto switchD\_001019da\_caseD\_b;   lVar31 \= lVar31 \* \*(long \*)(local\_2a8 \+ uVar30 \* 8); LAB\_00101cdc:   \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \= lVar31;   auVar66 \= local\_268;   cVar24 \= local\_268\[2\]; joined\_r0x00101d16:   local\_268 \= auVar66;   if (cVar24 \!= '\\0') goto switchD\_001019da\_caseD\_b;   goto LAB\_00101a60; switchD\_001019da\_caseD\_4:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   lVar31 \= FUN\_00101610();   if (7 \< (byte)uVar30) goto switchD\_001019da\_caseD\_b;   \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \= \*(long \*)(local\_2a8 \+ uVar30 \* 8\) \+ lVar31;   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_3:   bVar25 \= FUN\_00101480(local\_2a8);   uVar34 \= (ulong)bVar25;   uVar30 \= FUN\_00101610();   if (7 \< (byte)uVar34) goto switchD\_001019da\_caseD\_b;   \*(ulong \*)(local\_2a8 \+ uVar34 \* 8\) \= \*(ulong \*)(local\_2a8 \+ uVar34 \* 8\) ^ uVar30;   auVar66 \= local\_268;   cVar24 \= local\_268\[2\];   goto joined\_r0x00101d16; switchD\_001019da\_caseD\_2:   bVar25 \= FUN\_00101480(local\_2a8);   uVar30 \= (ulong)bVar25;   lVar31 \= FUN\_00101610();   if (7 \< (byte)uVar30) goto switchD\_001019da\_caseD\_b;   goto LAB\_00101cdc; } |
| :---- |

nah kemungkinan ini adalah interpreter dari VM, dilihat dari decompilenya

| puVar27 \= malloc(0xd34);            // buffer kode local\_238 \= calloc(0x24, 1);        // penanda block sudah didekripsi // salin 0x1a6 qword \+ 1 dword \= 0xd34 byte dari DAT\_00102200 local\_258 \= 0xd34;                  // ukuran kode uStack\_250 \= 0x60;                  // ukuran block local\_248 \= 0x24;                   // jumlah block (36) local\_230 \= \&DAT\_00102170;          // tabel hash FNV-32 per block local\_228 \= 0xc0dec0de6c617373;     // salt local\_220 \= param\_1;                // pointer input license |
| :---- |

tadi kita udah ngecek ada 2 section yg tidak standar yaitu .glaassf (blob flag terenkripsi dan .glass (blob VM)

setelah itu kita coba dekripsi bytecode (FUN\_00101480), intinya bytecode di 0x2200 itu masih terenkripsi dan didekripsi per block (96 byte) secara lazy saat VM membaca byte dari block itu. Dari disassembly FUN\_00101480 (0x1480–0x15c9):

| blk  \= pc / 0x60; seed \= 0xd34 ^ 0xc0dec0de ^ (blk \* 0x9e3779b9)      ^ ((blk \== 1 && DAT\_0010503c) ? 0x5a : 0);   // anti-debug for (tiap byte di block) {     seed ^= seed \<\< 13;  seed ^= seed \>\> 17;  seed ^= seed \<\< 5;   // xorshift32     byte ^= (uint8\_t)seed; } if (fnv32(block) \!= tabel\_0x2170\[blk\]) ERR \= 1;     // anti-tamper |
| :---- |

kemudian itu juga Opcode diacak (Fisher-Yates), byte opcode di bytecode bukan nomor handler langsung. Di decompile ada loop yg mengacak tabel 0..255 dulu:

| uVar26 \= 0x6c617373;                         // seed \= "lass" pbVar28 \= local\_118 \+ 0xff;                  // mulai dari index 255 do {     uVar26 \= uVar26 \<\< 0xd ^ uVar26;         // xorshift32 (13, 17, 5\)     uVar26 \= uVar26 ^ uVar26 \>\> 0x11;     uVar26 \= uVar26 \<\< 5 ^ uVar26;     uVar30 \= (ulong)uVar26 % (ulong)(uint)((0x100 \- (int)(local\_118 \+ 0xff)) \+ (int)pbVar28);     swap(\*pbVar28, local\_118\[uVar30\]);     pbVar28--; } while (pbVar28 \!= local\_118); |
| :---- |

yg perlu diperhatikan: pembagi/modulonya (0x100 \- (int)(local\_118+0xff)) \+ (int)pbVar28 \= i \+ 1 (mulai 256 lalu turun 1 tiap iterasi), bukan konstanta % 256\. Ini jebakan yg sempat bikin solver saya gagal.

lalu dibuat tabel invers untuk 20 entri pertama (local\_218 diisi 0xff, lalu local\_218\[tabel\[k\]\] \= k untuk k \= 0..0x13), dan dispatch-nya:

| bVar25 \= FUN\_00101480(...);                       // baca byte opcode switch (local\_218\[bVar25\]) { case 0: ... case 0x13: ... default: fail } |
| :---- |

Setelah itu semua saya coba minta Ai untuk membuatkan saya solve.py tapi salah. intinya itu salah kareana ada dua hal yg salah dan dua-duanya di bagian symbolic execution Z3. Disitu, Extract dipakai di opcode ROL8 tapi belum di-import, jadi NameError di ROL8 pertama (0x0017), lalu path awalnya dibuat BitVecVal(1, 1\) padahal And(...) butuh Bool, jadi sort mismatch di JNE pertama (0x002e). Dua error ini tertelan oleh except Exception: continue, jadi yg kelihatan cuma Halt paths: 0\. Setelah Extract dan BoolVal di-import dan path awal diganti BoolVal(True), solver menemukan 1 path HALT yg sukses, license NEVER\_TRUST\_THE\_FIRST\_CHECKER\_42, VM ACCEPT, dan flag berhasil didekripsi:

Flag: Gematik2026{th3\_m4ch1n3\_dr34m5\_1n\_3ncrypt3d\_b451c\_bl0ck5}

### SnakeByte {#snakebyte}

![][image67]  
Link AI: [https\://share.gemini.google/uhlN9kAw2RMt](https://share.gemini.google/uhlN9kAw2RMt)

#### **Technical Report**

Pertama cek file main  
![][image68]  
Saya coba mengekstrak arsipnya dengan python3 pyinstxtractor.py main (https\://github.com/extremecoders-re/pyinstxtractor)

| ❯ ls main\_extracted  PYZ.pyz PYZ.pyz\_extracted base\_library.zip libFLAC-c5c6b3bc.so.8.3.0 libSDL2-2-1667c208.0.so.0.2800.4 libSDL2\_image-2-6bbdaa8d.0.so.0.2.3 libSDL2\_mixer-2-673d03d7.0.so.0.600.3 libSDL2\_ttf-2-e6bdbc24.0.so.0.2000.1 libX11.so.6 libXau.so.6 libXdmcp.so.6 libasound-d80805e8.so.2.0.0 libatomic.so.1 libattr-4f2a9577.so.1.1.0 libbrotlicommon-f54d67a1.so.1.0.9 libbrotlidec-ffc423df.so.1.0.9 libbz2-a273e504.so.1.0.6 libbz2.so.1.0 libcap-79733b59.so.2.22 libcrypto.so.3 libdbus-1-5d678da9.so.3.14.14 libdw-0-780627ce.176.so libelf-0-3d9de92a.176.so libexpat.so.1 libffi.so.8 libfluidsynth-3137fad6.so.3.1.1 libfreetype-402bc0e3.so.6.18.3 libgcc\_s.so.1 libgcrypt-18957bae.so.11.8.2 libglib-2.0.so.0 libgomp-a34b3233.so.1.0.0 libgpg-error-3f09c3c7.so.0.10.0 libgthread-2.0.so.0 libharfbuzz-f991c6ff.so.0.50100.0 libjpeg-4617cdcb.so.62.3.0 liblz4-af1653fb.so.1.8.3 liblzma-004595ca.so.5.2.2 liblzma.so.5 libmpg123-fad61782.so.0.47.0 libogg-3f4a1572.so.0.8.5 libopus-56ba99ed.so.0.8.0 libopusfile-df4005ff.so.0.4.5 libpcre-9513aab5.so.1.2.0 libpcre2-8.so.0 libpng16-bb793e21.so.16.37.0 libpulse-5b5d1e90.so.0.23.0 libpulse-simple-4ba3beb5.so.0.1.1 libpulsecommon-14-80414fd3.2.so libpython3.13.so.1.0 libselinux-0922c95c.so.1 libsharpyuv-5ed6246f.so.0.0.1 libsndfile-2f719936.so.1.0.34 libstdc++.so.6 libsystemd-7fd64813.so.0.6.0 libtiff-23a934bd.so.5.8.0 libvorbis-ac399090.so.0.4.9 libvorbisenc-bb396c4a.so.2.0.12 libvorbisfile-8aced0b7.so.3.3.8 libwebp-3bee5bfa.so.7.1.8 libz.so.1 libzstd.so.1 main.pyc pygame pygame.libs pyi\_rth\_inspect.pyc pyiboot01\_bootstrap.pyc pyimod01\_archive.pyc pyimod02\_importers.pyc pyimod03\_ctypes.pyc python3.13 snake\_core.so struct.pyc |
| :---- |

kemudian kita coba baca main.pyc  
![][image69]

Kemudian coba kita baca isi main.pyc tanpa menjalankannya:

| python3 \- \<\<'EOF' import marshal with open("main\_extracted/main.pyc", "rb") as f:     f.read(16)                      \# lewati header pyc     c \= marshal.load(f) print("co\_names :", c.co\_names) print("co\_consts:", c.co\_consts) EOF |
| :---- |

output:  
co\_names : ('pygame', 'sys', 'random', 'base64', 'tempfile', 'ctypes', 'os', 'snake\_core', '\_\_name\_\_', 'run\_game')  
co\_consts: (0, None, '\_\_main\_\_')

dari situ kita tau kalo script hanya mengimport snake\_core, lalu memanggil run\_game. Semua logika game ada di snake\_core. Snake\_core tidak ada di arsip modul Python (PYZ), jadi ia berupa file terpisah: snake\_core.so. Jadi sekarang target analisis kita adalah snake\_core.so

Sekarang kita coba recon snake\_core.so:

| /mnt/c/K/c/gematik/rev/SnakeByte/main\_extracted ─── 01:56:33 AM  ❯ file snake\_core.so snake\_core.so: ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, BuildID\[sha1\]=19e00b681408b9b9aa8c3792eea10436cfece6a7, with debug\_info, not stripped  /mnt/c/K/c/gematik/rev/SnakeByte/main\_extracted ─── 01:56:39 AM  ❯ readelf \-Ws snake\_core.so \| grep \-E "pyx\_pf\|pyx\_pw"     84: 0000000000009a50   386 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pf\_10snake\_core\_8run\_game\_reset\_game     85: 0000000000009be0     5 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pw\_10snake\_core\_8run\_game\_1reset\_game     86: 0000000000009bf0  4969 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pw\_10snake\_core\_3draw\_grid     87: 000000000000af60 11509 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pf\_10snake\_core\_\_dead\_code\_extract\_flag.isra.0     88: 000000000000dc60     5 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pw\_10snake\_core\_1\_dead\_code\_extract\_flag     89: 000000000000dc70 45757 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pf\_10snake\_core\_4run\_game.isra.0     91: 0000000000018f30    16 FUNC    LOCAL  DEFAULT   12 \_\_pyx\_pw\_10snake\_core\_5run\_game  /mnt/c/K/c/gematik/rev/SnakeByte/main\_extracted ─── 01:57:08 AM  ❯ strings \-n 6 snake\_core.so \| grep \-iE "CYTHON\_COMPRESS\|decompress\|zlib" decompress Failed to import '%.20s.decompress' \- cannot initialise module strings. String compression was configured with the C macro 'CYTHON\_COMPRESS\_STRINGS=%d'. \_\_Pyx\_DecompressString decompress decompressed  /mnt/c/K/c/gematik/rev/SnakeByte/main\_extracted ─── 01:57:15 AM  ❯ readelf \-S \-W snake\_core.so There are 37 section headers, starting at offset 0xa1418: Section Headers:   \[Nr\] Name              Type            Address          Off    Size   ES Flg Lk Inf Al   \[ 0\]                   NULL            0000000000000000 000000 000000 00      0   0  0   \[ 1\] .note.gnu.build-id NOTE            0000000000000238 000238 000024 00   A  0   0  4   \[ 2\] .gnu.hash         GNU\_HASH        0000000000000260 000260 00002c 00   A  3   0  8   \[ 3\] .dynsym           DYNSYM          0000000000000290 000290 000e10 18   A  4   1  8   \[ 4\] .dynstr           STRTAB          00000000000010a0 0010a0 000ace 00   A  0   0  1   \[ 5\] .gnu.version      VERSYM          0000000000001b6e 001b6e 00012c 02   A  3   0  2   \[ 6\] .gnu.version\_r    VERNEED         0000000000001ca0 001ca0 000020 00   A  4   1  8   \[ 7\] .rela.dyn         RELA            0000000000001cc0 001cc0 000c90 18   A  3   0  8   \[ 8\] .rela.plt         RELA            0000000000002950 002950 000a98 18  AI  3  22  8   \[ 9\] .init             PROGBITS        0000000000004000 004000 000017 00  AX  0   0  4   \[10\] .plt              PROGBITS        0000000000004020 004020 000720 10  AX  0   0 16   \[11\] .plt.got          PROGBITS        0000000000004740 004740 000010 08  AX  0   0  8   \[12\] .text             PROGBITS        0000000000004760 004760 0147e0 00  AX  0   0 32   \[13\] .fini             PROGBITS        0000000000018f40 018f40 000009 00  AX  0   0  4   \[14\] .rodata           PROGBITS        0000000000019000 019000 002130 00   A  0   0 32   \[15\] .eh\_frame\_hdr     PROGBITS        000000000001b130 01b130 00028c 00   A  0   0  4   \[16\] .eh\_frame         PROGBITS        000000000001b3c0 01b3c0 000ccc 00   A  0   0  8   \[17\] .init\_array       INIT\_ARRAY      000000000001dd00 01cd00 000008 08  WA  0   0  8   \[18\] .fini\_array       FINI\_ARRAY      000000000001dd08 01cd08 000008 08  WA  0   0  8   \[19\] .data.rel.ro      PROGBITS        000000000001dd10 01cd10 000008 00  WA  0   0  8   \[20\] .dynamic          DYNAMIC         000000000001dd18 01cd18 0001c0 10  WA  4   0  8   \[21\] .got              PROGBITS        000000000001ded8 01ced8 000110 08  WA  0   0  8   \[22\] .got.plt          PROGBITS        000000000001dfe8 01cfe8 0003a0 08  WA  0   0  8   \[23\] .data             PROGBITS        000000000001e3a0 01d3a0 0008a0 00  WA  0   0 32   \[24\] .bss              NOBITS          000000000001ec40 01dc40 0007d8 00  WA  0   0 32   \[25\] .comment          PROGBITS        0000000000000000 01dc40 00001f 01  MS  0   0  1   \[26\] .debug\_aranges    PROGBITS        0000000000000000 01dc5f 0000d0 00      0   0  1   \[27\] .debug\_info       PROGBITS        0000000000000000 01dd2f 02fd4e 00      0   0  1   \[28\] .debug\_abbrev     PROGBITS        0000000000000000 04da7d 00089e 00      0   0  1   \[29\] .debug\_line       PROGBITS        0000000000000000 04e31b 01a9b9 00      0   0  1   \[30\] .debug\_str        PROGBITS        0000000000000000 068cd4 004b33 01  MS  0   0  1   \[31\] .debug\_line\_str   PROGBITS        0000000000000000 06d807 0002fe 01  MS  0   0  1   \[32\] .debug\_loclists   PROGBITS        0000000000000000 06db05 02a7e0 00      0   0  1   \[33\] .debug\_rnglists   PROGBITS        0000000000000000 0982e5 005e2b 00      0   0  1   \[34\] .symtab           SYMTAB          0000000000000000 09e110 001950 18     35 121  8   \[35\] .strtab           STRTAB          0000000000000000 09fa60 001848 00      0   0  1   \[36\] .shstrtab         STRTAB          0000000000000000 0a12a8 00016e 00      0   0  1 Key to Flags:   W (write), A (alloc), X (execute), M (merge), S (strings), I (info),   L (link order), O (extra OS processing required), G (group), T (TLS),   C (compressed), x (unknown), o (OS specific), E (exclude),   D (mbind), l (large), p (processor specific) |
| :---- |

Disitu kita nemu 4 section yg penting:  
1\. .text  
2\. .rodata  
3\. .data  
4\. .symtab

disitu juga terlihat:  
'CYTHON\_COMPRESS\_STRINGS=%d'.  
\_\_Pyx\_DecompressString  
Cython mengompres konstanta string modul ini dengan zlib. Itu sebabnya strings tidak menampilkan nama seperti raw\_bin, temp\_path, native\_lib dengan jelas, dan konstanta penting tidak terbaca.

Setelah itu saya mencoba untuk menganalisis .rodata dengan cara dump section .rodata. karena konstanta terkompresi Cython adalah data read-only, jadi paling mungkin ada di .rodata. Kita dump section itu ke file supaya bisa dianalisis.

| from pathlib import Path from elftools.elf.elffile import ELFFile def dump\_elf\_sections(elf\_path: str, out\_dir: str \= "sections") \-\> None:     out \= Path(out\_dir)     out.mkdir(parents=True, exist\_ok=True)     with Path(elf\_path).open("rb") as f:         elf \= ELFFile(f)         for idx, sec in enumerate(elf.iter\_sections()):             name \= sec.name or f"unnamed\_{idx}"             safe\_name \= name.lstrip(".").replace("/", "\_")             data \= sec.data()  \# .bss otomatis mengembalikan byte kosong sesuai ukuran             target \= out / f"{idx:02d}\_{safe\_name}.bin"             target.write\_bytes(data)             print(f"\[{idx:02d}\] {name:\<18} offset=0x{sec\['sh\_offset'\]:\<8x} size={len(data):\<8} \-\> {target}") if \_\_name\_\_ \== "\_\_main\_\_":     dump\_elf\_sections("snake\_core.so") |
| :---- |

Dengan itu kita dapatkan:  
\[14\] .rodata            offset=0x19000    size=8496     \-\> sections/14\_rodata.bin  
saya coba cari tanda awal stream zlib:  
![][image70]  
header zlib selalu dimulai 0x78 kemudian itu diikuti byte tingkat kompresi (01, 5e, 9c, atau da). Di sini 78 da (kompresi maksimum) di offset 0xba0. Byte tepat sebelumnya bernilai nol (kemungkinan padding perataan)

Untuk menemukan header tanpa tahu offsetnya, kita harus pindai file lalu uji tiap kandidat dengan zlib.decompressobj(). Selanjutnya kita dekompres dan baca isinya:

| import zlib u \= open("14\_rodata.bin", "rb").read() pool \= zlib.decompressobj().decompress(u\[0xba0:\]) print(len(pool))                       \# 22789 open("pool.bin", "wb").write(pool) |
| :---- |

![][image71]  
Di dalam pool ada nama B64\_PAYLOAD, CDLL, tempfile, mkstemp, ctypes, native\_lib, extract\_core, create\_string\_buffer. Pada offset 1185 muncul teks f0VMRgIBAQ…

setelah saya perhatikan f0VMRgIBAQ... merupakan Base64 (pengkodean biner ke teks) dari byte 7f 45 4c 46, yaitu magic number ELF (\\x7fELF). Jadi di pool ada file ELF yang disimpan sebagai teks. Kemudian dicoba:

| import zlib, re, base64 u \= open("14\_rodata.bin", "rb").read() \# 1\. dekompres blob di offset 0xba0 (offset ini dari header zlib 78 da) pool \= zlib.decompressobj().decompress(u\[0xba0:\]) \# 2\. ambil teks Base64 yang diawali "f0VMRg" (= b64 dari 7f 45 4c 46, magic ELF) j \= pool.find(b"f0VMRg") b64 \= re.match(rb"\[A-Za-z0-9+/\]+={0,2}", pool\[j:\]).group(0) \# 3\. decode lalu simpan open("payload.so", "wb").write(base64.b64decode(b64 \+ b"=" \* ((-len(b64)) % 4))) |
| :---- |

didapatkan payload.so

Setelah itu saya memeriksa apakah hasilnya benar-benar file ELF yang valid.  
![][image72]  
Dari situ kita tau payload berhasil diekstrak dengan benar. Langkah berikutnya adalah melihat fungsi dan data di dalamnya.  
![][image73]  
disitu ada fungsi buatan yaitu extract\_core. kemudian cek juga:  
![][image74]  
ada flag palsu disitu.

next saya coba cek decompiler fungsi extract\_core di ghidra:

| void extract\_core(long param\_1) {   uint uVar1;   int iVar2;   uint uVar3;   long lVar4;   byte \*pbVar5;   byte local\_188 \[4\];   byte abStack\_184 \[256\];   int local\_84;   uint local\_80;   uint local\_7c;   byte local\_78 \[48\];   byte local\_48 \[39\];   byte local\_21;   char \*local\_20;   char \*local\_18;   int local\_10;   int local\_c;      local\_18 \= "Gematik2026{th1s\_1s\_a\_f4k3\_fl4g\_k33p\_try1ng}";   local\_20 \= "Gematik2026{alm0st\_th3r3\_but\_n0t\_qu1t3\_y3t}";   local\_48\[0\] \= 0;   local\_48\[1\] \= 0xe7;   local\_48\[2\] \= 0xe8;   local\_48\[3\] \= 0xf1;   local\_48\[4\] \= 0xc5;   local\_48\[5\] \= 0xb7;   local\_48\[6\] \= 0xd2;   local\_48\[7\] \= 0xfc;   local\_48\[8\] \= 0xe5;   local\_48\[9\] \= 0xee;   local\_48\[10\] \= 0xd9;   local\_48\[0xb\] \= 0x9f;   local\_48\[0xc\] \= 0xa0;   local\_48\[0xd\] \= 0x7e;   local\_48\[0xe\] \= 0x4b;   local\_48\[0xf\] \= 0x8b;   local\_48\[0x10\] \= 0x3c;   local\_48\[0x11\] \= 0x91;   local\_48\[0x12\] \= 0x62;   local\_48\[0x13\] \= 0x2e;   local\_48\[0x14\] \= 0x6e;   local\_48\[0x15\] \= 0x21;   local\_48\[0x16\] \= 0x2e;   local\_48\[0x17\] \= 0x4f;   local\_48\[0x18\] \= 0x79;   local\_48\[0x19\] \= 0x7f;   local\_48\[0x1a\] \= 0x52;   local\_48\[0x1b\] \= 0x66;   local\_48\[0x1c\] \= 0x44;   local\_48\[0x1d\] \= 0x24;   local\_48\[0x1e\] \= 0x62;   local\_48\[0x1f\] \= 0xf3;   local\_48\[0x20\] \= 0xcd;   local\_48\[0x21\] \= 0xfb;   local\_48\[0x22\] \= 0xf8;   local\_78\[0\] \= 1;   local\_78\[1\] \= 0xaa;   local\_78\[2\] \= 2;   local\_78\[3\] \= 1;   local\_78\[4\] \= 1;   local\_78\[5\] \= 0;   local\_78\[6\] \= 2;   local\_78\[7\] \= 2;   local\_78\[8\] \= 3;   local\_78\[9\] \= 0;   local\_78\[10\] \= 2;   local\_78\[0xb\] \= 1;   local\_78\[0xc\] \= 0x13;   local\_78\[0xd\] \= 2;   local\_78\[0xe\] \= 3;   local\_78\[0xf\] \= 6;   local\_78\[0x10\] \= 0;   local\_78\[0x11\] \= 3;   local\_78\[0x12\] \= 5;   local\_78\[0x13\] \= 0;   local\_78\[0x14\] \= 1;   local\_78\[0x15\] \= 4;   local\_78\[0x16\] \= 2;   local\_78\[0x17\] \= 0;   local\_78\[0x18\] \= 1;   local\_78\[0x19\] \= 7;   local\_78\[0x1a\] \= 2;   local\_78\[0x1b\] \= 3;   local\_78\[0x1c\] \= 7;   local\_78\[0x1d\] \= 1;   local\_78\[0x1e\] \= 3;   local\_78\[0x1f\] \= 8;   local\_78\[0x20\] \= 2;   local\_78\[0x21\] \= 9;   local\_78\[0x22\] \= 2;   local\_78\[0x23\] \= 0x23;   local\_78\[0x24\] \= 10;   local\_78\[0x25\] \= 8;   local\_78\[0x26\] \= 0xb;   pbVar5 \= local\_188;   for (lVar4 \= 0x22; lVar4 \!= 0; lVar4 \= lVar4 \+ \-1) {     pbVar5\[0\] \= 0;     pbVar5\[1\] \= 0;     pbVar5\[2\] \= 0;     pbVar5\[3\] \= 0;     pbVar5\[4\] \= 0;     pbVar5\[5\] \= 0;     pbVar5\[6\] \= 0;     pbVar5\[7\] \= 0;     pbVar5 \= pbVar5 \+ 8;   }   local\_84 \= \-1;   local\_c \= 1; LAB\_00101529:   while( true ) {     uVar3 \= local\_80;     iVar2 \= local\_84;     if (local\_c \== 0\) {       for (local\_10 \= 0; local\_10 \< 0x23; local\_10 \= local\_10 \+ 1\) {         \*(byte \*)(param\_1 \+ local\_10) \= local\_48\[local\_10\];       }       \*(undefined1 \*)(param\_1 \+ 0x23) \= 0;       return;     }     uVar1 \= local\_80 \+ 1;     local\_80 \= uVar1;     local\_21 \= local\_78\[(int)uVar3\];     if (local\_21 \!= 0xb) break;     local\_c \= 0;   }   if (local\_21 \< 0xc) {     if (local\_21 \== 10\) {       if (local\_7c \== 0\) {         local\_80 \= (uint)local\_78\[(int)uVar1\];       }       else {         local\_80 \= uVar3 \+ 2;       }       goto LAB\_00101529;     }     if (10 \< local\_21) goto LAB\_00101521;     if (local\_21 \== 9\) {       local\_7c \= (uint)(local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \== local\_78\[(int)(uVar3 \+ 2)\]);       local\_80 \= uVar3 \+ 3;       goto LAB\_00101529;     }     if (local\_21 \< 10\) {       if (local\_21 \== 8\) {         local\_80 \= uVar3 \+ 2;         local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \= local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \+ 1;         goto LAB\_00101529;       }       if (local\_21 \< 9\) {         if (local\_21 \== 7\) {           local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \=                local\_188\[(int)(uint)local\_78\[(int)(uVar3 \+ 2)\]\] \+                local\_188\[(int)(uint)local\_78\[(int)uVar1\]\];           local\_80 \= local\_80 \+ 2;           goto LAB\_00101529;         }         if (local\_21 \< 8\) {           if (local\_21 \== 6\) {             local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \=                  local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \-                  local\_188\[(int)(uint)local\_78\[(int)(uVar3 \+ 2)\]\];             local\_80 \= local\_80 \+ 2;             goto LAB\_00101529;           }           if (local\_21 \< 7\) {             if (local\_21 \== 5\) {               local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \=                    local\_188\[(int)(uint)local\_78\[(int)(uVar3 \+ 2)\]\] ^                    local\_188\[(int)(uint)local\_78\[(int)uVar1\]\];               local\_80 \= local\_80 \+ 2;               goto LAB\_00101529;             }             if (local\_21 \< 6\) {               if (local\_21 \== 4\) {                 local\_48\[(int)(uint)local\_188\[(int)(uint)local\_78\[(int)uVar1\]\]\] \=                      local\_188\[(int)(uint)local\_78\[(int)(uVar3 \+ 2)\]\];                 local\_80 \= uVar3 \+ 3;                 goto LAB\_00101529;               }               if (local\_21 \< 5\) {                 if (local\_21 \== 3\) {                   local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \=                        local\_48\[(int)(uint)local\_188\[(int)(uint)local\_78\[(int)(uVar3 \+ 2)\]\]\];                   local\_80 \= local\_80 \+ 2;                   goto LAB\_00101529;                 }                 if (local\_21 \< 4\) {                   if (local\_21 \== 1\) {                     local\_80 \= uVar3 \+ 2;                     local\_84 \= local\_84 \+ 1;                     local\_188\[(long)local\_84 \+ 4\] \= local\_78\[(int)uVar1\];                     goto LAB\_00101529;                   }                   if (local\_21 \== 2\) {                     local\_84 \= local\_84 \+ \-1;                     local\_80 \= uVar3 \+ 2;                     local\_188\[(int)(uint)local\_78\[(int)uVar1\]\] \= local\_188\[(long)iVar2 \+ 4\];                     goto LAB\_00101529;                   }                 }               }             }           }         }       }     }   } LAB\_00101521:   local\_c \= 0;   goto LAB\_00101529; }  |
| :---- |

kemudian dari situ kita bisa buat script solve.py:

| local\_48 \= bytearray(\[     0x00, 0xe7, 0xe8, 0xf1, 0xc5, 0xb7, 0xd2, 0xfc, 0xe5, 0xee, 0xd9, 0x9f,     0xa0, 0x7e, 0x4b, 0x8b, 0x3c, 0x91, 0x62, 0x2e, 0x6e, 0x21, 0x2e, 0x4f,     0x79, 0x7f, 0x52, 0x66, 0x44, 0x24, 0x62, 0xf3, 0xcd, 0xfb, 0xf8,     0x00, 0x00, 0x00, 0x00, \]) local\_78 \= \[     1, 0xaa, 2, 1, 1, 0, 2, 2, 3, 0, 2, 1, 0x13, 2, 3, 6,     0, 3, 5, 0, 1, 4, 2, 0, 1, 7, 2, 3, 7, 1, 3, 8,     2, 9, 2, 0x23, 10, 8, 11, \] def run\_vm() \-\> bytes:     mem \= bytearray(260)  \# mem\[0..3\] \= local\_188, mem\[4..259\] \= abStack\_184     sp \= \-1     cmp\_flag \= 0     ip \= 0     while True:         u3 \= ip         i2 \= sp         u1 \= ip \+ 1         ip \= u1         op \= local\_78\[u3\]         if op \== 11:  \# 0xb: halt             break         elif op \== 10:  \# 0xa: jump if cmp\_flag \== 0             if cmp\_flag \== 0:                 ip \= local\_78\[u1\]             else:                 ip \= u3 \+ 2         elif op \== 9:             cmp\_flag \= int(mem\[local\_78\[u1\]\] \== local\_78\[u3 \+ 2\])             ip \= u3 \+ 3         elif op \== 8:             mem\[local\_78\[u1\]\] \= (mem\[local\_78\[u1\]\] \+ 1\) & 0xFF             ip \= u3 \+ 2         elif op \== 7:             mem\[local\_78\[u1\]\] \= (mem\[local\_78\[u3 \+ 2\]\] \+ mem\[local\_78\[u1\]\]) & 0xFF             ip \= u3 \+ 3         elif op \== 6:             mem\[local\_78\[u1\]\] \= (mem\[local\_78\[u1\]\] \- mem\[local\_78\[u3 \+ 2\]\]) & 0xFF             ip \= u3 \+ 3         elif op \== 5:             mem\[local\_78\[u1\]\] \= (mem\[local\_78\[u3 \+ 2\]\] ^ mem\[local\_78\[u1\]\]) & 0xFF             ip \= u3 \+ 3         elif op \== 4:             local\_48\[mem\[local\_78\[u1\]\]\] \= mem\[local\_78\[u3 \+ 2\]\]             ip \= u3 \+ 3         elif op \== 3:             mem\[local\_78\[u1\]\] \= local\_48\[mem\[local\_78\[u3 \+ 2\]\]\]             ip \= u3 \+ 3         elif op \== 1:             sp \+= 1             mem\[sp \+ 4\] \= local\_78\[u1\]             ip \= u3 \+ 2         elif op \== 2:             mem\[local\_78\[u1\]\] \= mem\[i2 \+ 4\]             sp \= i2 \- 1             ip \= u3 \+ 2         else:             raise ValueError(f"Unknown opcode {op} at offset {u3}")     return bytes(local\_48\[:0x23\]) if \_\_name\_\_ \== "\_\_main\_\_":     out \= run\_vm()     print("Bytes:", out.hex())     print("Decoded:", out.decode("utf-8", errors="replace")) |
| :---- |

Flag: Gematik2026{sn4k3\_g4m3\_w45\_4\_d3c0y}

### **Pandora Whitebox**

![][image75]  
LinkAI: [https\://share.gemini.google/6sbYS9nZoUwY](https://share.gemini.google/6sbYS9nZoUwY)

#### **Technical Report**

Oke jadi penulis dikasih chall dengan extension .apk, hmm…. mungkin ini mobile apps. nah setelah di decompile dengan menggunakan [https\://www\.decompiler.com/](https://www.decompiler.com/), di ketahui bahwa ini adalah aplikasi Flutter dengan library native tambahan (libnative-lib.so). Saya cek string di library tersebut dan di libapp.so   
![][image76]  
terdapat beberapa temuan menarik seperti verify\_ciphertext ptrace serta fopen yang biasanya berarti menerapkan anti-debug, ptrace dapat digunakan untuk mendeteksi apakah proses sedang di-debug. Sementara fopen, fgets, dan strstr dapat digunakan untuk membaca informasi sistem dan mencari indikator tertentu.

![][image77]  
okee kita mendapatkan .rodata, biasanya .rodata dapat string, key, bytecode, maupun data yang digunakan untuk proses validasi.

![][image78]  
Di dalam verify\_ciphertext terdapat pemeriksaan anti-debug/anti-Frida (membaca /proc/self/maps dan memanggil ptrace pembentukan std::string dari input serta pemanggilan beberapa fungsi internal 0x21bf0 0x22180 dan 0x22450 yang membentuk alur *bytecode interpreter*  VM kustom

Kemudian pada *disassembly* 0x22560–0x225a5 bagian dari fungsi 0x22450 terlihat *branch* di 0x2257a yang menyusun karakter ke dalam objek std::string r12

![][image79]  
dapat diliayt register rbp menunjuk ke data terenkripsi pada offset 0x16600 di dalam libnative-lib.so.  
Indeks iterasi disimpan pada rbx 0, 1, 2, ... hingga 0x32 / 51 byte karena cmp rbx, 0x33 pada bagian lanjutan loop  
Setiap byte pada \[rbx \+ rbp\*1\] diambil, di-*XOR* dengan konstanta 0x7f lalu dimasukkan ke std::string melalui push\_back.

![][image80]  
Ekstraksi Data dari Offset 0x16600 Melalui hexdump pada offset 0x16600 sepanjang 51 0x33

![][image81]  
Flag : Gematik2026{h1dd3n\_0pc0d3s\_c4nn0t\_pr0t3ct\_y0ur\_k3y}


## **Cryptography**

### **Obsidian Matrix** {#obsidian-matrix}

![][image82]  
Link AI: [https\://share.gemini.google/uhlN9kAw2RMt](https://share.gemini.google/uhlN9kAw2RMt)

#### **Technical Report** {#technical-report-8}

Pertama kita cek chall.py

| \#\!/usr/bin/env python3 import hashlib P \= 2\*\*512 \- 569 C \= "()\_+-={}\[\];:,.?¢™§¤µ±×÷©®°¶·¸º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ" D \= "\!@\#\$%^&\*\<\>\|\\\\" IDX \= {c: i for i, c in enumerate(C)} def decode(s):     n, mul \= 0, 1     for ch in s:         n \+= IDX\[ch\] \* mul         mul \*= len(C)     return n def get\_h(i):     return int(hashlib.sha256(str(i).encode()).hexdigest(), 16\) % P lines \= open("ciphertext.txt").read().splitlines() print(f"\[\*\] Loaded {len(lines)} lines. Modulus is {P.bit\_length()} bits.\\n") for i, line in enumerate(lines\[:10\]):     line \= line.strip()          j \= len(line)     while j \> 0 and line\[j \- 1\] in D:         j \-= 1              payload, tail \= line\[:j\], line\[j:\]     val \= decode(payload)          print(f"\[{i:03d}\] tail: {tail: \<5} bits: {val.bit\_length()}") |
| :---- |

Intinya P \= 2\*\*512 \- 569 adalah modulus 512-bit. Semua hitungan matematikanya nanti dilakukan di modulo ini. C adalah alfabet 51 karakter untuk menulis angka. Jadi payload tiap baris adalah bilangan basis 51\. Kemudian decode(s) mengubah string payload menjadi integer. Karakter pertama adalah digit terkecil (little-endian). D adalah kumpulan simbol "tail". Loop while ... in D membuang simbol-simbol itu dari ujung kanan baris, sehingga baris terpisah menjadi payload (diubah jadi angka dengan decode) dan tail (hanya dicetak). Fungsi get\_h(i) menghitung SHA-256 dari nomor baris i, lalu dimodulo P menghasilkan angka 256 bit. Bagian utama dari kode itu cuma memuat ciphertext.txt, mencetak jumlah baris, terus menampilkan tail dan ukuran bit dari 10 baris pertama.

Disitu kalo diperhatikan get\_h cuma didefinisikan, tapi tidak dipakai.

![][image83]  
kemudian cek panjang dari ciphertextnya didapat berisi 1000 baris dengan akhir baris \\r\\n (CRLF). Kita harus parsing pakai newline="" dan split("\\r\\n") supaya akhir baris tidak berubah.

Selanjutnya dilakukan parsing dan diagnosa awal untuk memastikan decode benar dan melihat bentuk data.

| parse.py import hashlib P \= 2\*\*512 \- 569 C \= "()\_+-={}\[\];:,.?¢™§¤µ±×÷©®°¶·¸º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ" D \= "\!@\#\$%^&\*\<\>\|\\\\" IDX \= {c: i for i, c in enumerate(C)} def decode(s):     n, mul \= 0, 1     for ch in s:         n \+= IDX\[ch\] \* mul         mul \*= len(C)     return n def get\_h(i):     return int(hashlib.sha256(str(i).encode()).hexdigest(), 16\) % P raw \= open("ciphertext.txt", encoding="utf-8", newline="").read().split("\\r\\n") lines \= \[l for l in raw if l\] over\_p \= sum(1 for l in lines if decode(l.rstrip(D)) \>= P) tail\_lens \= {} for l in lines:     t \= l\[len(l.rstrip(D)):\]     tail\_lens\[len(t)\] \= tail\_lens.get(len(t), 0\) \+ 1 print(f"Total lines: {len(lines)}, val \>= P: {over\_p}, tail lengths: {tail\_lens}") for i in range(5):     line \= lines\[i\]     payload \= line.rstrip(D)     tail \= line\[len(payload):\]     val \= decode(payload)     h \= get\_h(i)     sub \= (val \- h) % P     xor \= val ^ h     print(f"\\n\[{i}\] len\_payload={len(payload)} tail={tail\!r} val\_bits={val.bit\_length()}")     print("  val :", hex(val))     print("  h   :", hex(h))     print("  val-h mod P :", hex(sub))     print("  val^h       :", hex(xor)) |
| :---- |

Output:  
\[0\] len\_payload=91 tail='\!@@' val\_bits=512  
  val : 0xca79879fcbabc4b0027c9fa040e84eda534bb9c16c275353880d38db9d09411d9511ebac25978f61f950acf3a51742d3d94ea866bd39373792937adbd329b5d6  
  h   : 0x5feceb66ffc86f38d952786c6d696c79c2dbc239dd4e91b46729d73a27fb57e9  
  val-h mod P : 0xca79879fcbabc4b0027c9fa040e84eda534bb9c16c275353880d38db9d09411d3525004525cf20291ffe348737add65a1672e62cdfeaa5832b69a3a1ab2e5ded  
  val^h       : 0xca79879fcbabc4b0027c9fa040e84eda534bb9c16c275353880d38db9d09411dcafd00cada5fe0592002d49fc87e2eaa1b956a5f6077a683f5baade1f4d2e23f  
\[1\] len\_payload=91 tail='@\!\$' val\_bits=511  
\[2\] len\_payload=90 tail='\*%%' val\_bits=509  
\[3\] len\_payload=91 tail='\#\$@@' val\_bits=512  
\[4\] len\_payload=90 tail='\!\!@\#' val\_bits=509

Kita bisa liat disitu ada 1000 baris ciphertext, tidak ada val \>= P (0 baris) yg berarti semua payload adalah elemen sah modulo P, panjang tail 1 sampai 4, merata (237 sampai 262 per panjang), val\_bits berukuran 509 sampai 512 bit, kemudian 256 bit teratas val tidak berubah pada val \- h (h hanya 256 bit, val 512 bit) yg berarti val bukan h ditambah sesuatu yang kecil.

Selanjutnya saya mencoba analisis tailnya buat memeriksa apakah informasi di tail atau tidak.

| tail.py import hashlib from collections import Counter P \= 2\*\*512 \- 569 C \= "()\_+-={}\[\];:,.?¢™§¤µ±×÷©®°¶·¸º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ" D \= "\!@\#\$%^&\*\<\>\|\\\\" IDX\_C \= {c: i for i, c in enumerate(C)} IDX\_D \= {c: i for i, c in enumerate(D)} def decode(s):     n, mul \= 0, 1     for ch in s:         n \+= IDX\_C\[ch\] \* mul         mul \*= len(C)     return n def get\_h(i):     return int(hashlib.sha256(str(i).encode()).hexdigest(), 16\) % P raw \= open("ciphertext.txt", encoding="utf-8", newline="").read().split("\\r\\n") lines \= \[l for l in raw if l\] parsed \= \[\] for i, line in enumerate(lines):     payload \= line.rstrip(D)     tail \= line\[len(payload):\]     val \= decode(payload)     parsed.append((i, len(payload), tail, val, get\_h(i))) print("Payload lengths:", Counter(x\[1\] for x in parsed)) print("Tail char counts:", Counter(ch for x in parsed for ch in x\[2\])) print("First 15 tails:", \[x\[2\] for x in parsed\[:15\]\]) \# Cek apakah ada selisih berurutan (val\[i+1\] \- val\[i\]) mod P yang "kecil" atau berpola diffs \= \[((parsed\[i+1\]\[3\] \- parsed\[i\]\[3\]) % P).bit\_length() for i in range(len(parsed)-1)\] print("Min/Max bit\_length of (val\[i+1\] \- val\[i\]) % P:", min(diffs), max(diffs)) |
| :---- |

Output:  
Payload lengths: Counter({91: 632, 90: 368})  
Tail char counts: Counter({'\$': 535, '@': 516, '\!': 515, '\#': 486, '\*': 135, '&': 120, '%': 113, '^': 111})  
First 15 tails: \['\!@@', '@\!\$', '\*%%', '\#\$@@', '\!\!@\#', '&', '\#\!', '\$\$\$\$', '\#\$', '\$\!@', '@\!', '\$\!\!', '@\#\$\$', '^%\*^', '\!\!\#\#'\]  
Min/Max bit\_length of (val\[i+1\] \- val\[i\]) % P: 500 512

| tail2.py from collections import Counter raw \= open("ciphertext.txt", encoding="utf-8", newline="").read().split("\\r\\n") lines \= \[l for l in raw if l\] D \= "\!@\#\$%^&\*\<\>\|\\\\" tails \= \[l\[len(l.rstrip(D)):\] for l in lines\] has\_special \= Counter(any(c in "%^&\*" for c in t) for t in tails) print("Tail contains %^&\*:", has\_special) \# Lihat 25 baris pertama: indeks, len\_payload, tail for i in range(25):     p \= lines\[i\].rstrip(D)     t \= lines\[i\]\[len(p):\]     print(f"{i:03d}: len={len(p)} tail={t\!r}") |
| :---- |

Output:  
Tail contains %^&\*: Counter({False: 811, True: 189})  
000: len=91 tail='\!@@'  
001: len=91 tail='@\!\$'  
002: len=90 tail='\*%%'  
003: len=91 tail='\#\$@@'  
004: len=90 tail='\!\!@\#'  
005: len=91 tail='&'  
006: len=91 tail='\#\!'  
007: len=90 tail='\$\$\$\$'  
008: len=91 tail='\#\$'  
009: len=91 tail='\$\!@'  
010: len=90 tail='@\!'  
011: len=91 tail='\$\!\!'  
012: len=91 tail='@\#\$\$'  
013: len=91 tail='^%\*^'  
014: len=90 tail='\!\!\#\#'  
015: len=91 tail='\!\#\$'  
016: len=91 tail='&^^\*'  
017: len=91 tail='\$@\$'  
018: len=90 tail='@'  
019: len=91 tail='\$'  
020: len=91 tail='\!@\$\$'  
021: len=90 tail='^%'  
022: len=91 tail='@'  
023: len=91 tail='@\$\#'  
024: len=91 tail='@\$\#\#'

Dari kedua script itu ditemukan beberapa temuan. Pertama, simbol tail disitu seperti terbagi menjadi 2 kelompok yaitu simbol \$ @ \! \# (sering muncul) dan \* & % ^ (jarang muncul) (Kemungkinan tail bukan hiasan acak, tapi dipilih dari 2 alfabet yg berbeda jadi ada kemungkinan informasi)  
Kedua, dari Tail contains %^&\*: False: 811 dan True: 189, kita bisa lihat 189 baris true bertail %^&\*, yg berarti 811nya bertail \!@\#\$. kalo kita buat jadi persentase 811 baris (81%) dan 189 baris (19%). Itu kalo kita lihat output sebelumnya (Tail char counts: Counter({'\$': 535, '@': 516, '\!': 515, '\#': 486, '\*': 135, '&': 120, '%': 113, '^': 111})) itu totalnya yg jarang muncul 479 ('\*': 135, '&': 120, '%': 113, '^': 111\) dan yg sering muncul 2052 ('\$': 535, '@': 516, '\!': 515, '\#': 486\) klo dibuat persentase total simbol kelompok jarang adalah sekitar 18,9% (hampir sama). Kemungkinan tail membawa satu label per baris yg termasuk kelas A (811 baris (sekitar 81%) bertail dari \!@\#\$) atau kelas B (189 baris (sekitar 19%) bertail dari %^&\*). Pembagian 811 dan 189 sangat tidak seimbang, kemungkinan disengaja oleh pembuat soal.  
kemudian dicoba ek cepat perkalian/invers modular dan selisih dengan get\_h

| invers.py import hashlib P \= 2\*\*512 \- 569 C \= "()\_+-={}\[\];:,.?¢™§¤µ±×÷©®°¶·¸º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ" D \= "\!@\#\$%^&\*\<\>\|\\\\" IDX \= {c: i for i, c in enumerate(C)} def decode(s):     n, mul \= 0, 1     for ch in s:         n \+= IDX\[ch\] \* mul         mul \*= len(C)     return n def get\_h(i):     return int(hashlib.sha256(str(i).encode()).hexdigest(), 16\) % P lines \= \[l for l in open("ciphertext.txt", encoding="utf-8", newline="").read().split("\\r\\n") if l\] for i in range(5):     val \= decode(lines\[i\].rstrip(D))     h \= get\_h(i)     mul\_inv \= (val \* pow(h, \-1, P)) % P     mul\_dir \= (val \* h) % P     print(f"\[{i}\] val/h mod P bitlen={mul\_inv.bit\_length()} \| val\*h mod P bitlen={mul\_dir.bit\_length()}") |
| :---- |

Output:  
\[0\] val/h mod P bitlen=508 \| val\*h mod P bitlen=512  
\[1\] val/h mod P bitlen=512 \| val\*h mod P bitlen=511  
\[2\] val/h mod P bitlen=512 \| val\*h mod P bitlen=512  
\[3\] val/h mod P bitlen=511 \| val\*h mod P bitlen=508  
\[4\] val/h mod P bitlen=511 \| val\*h mod P bitlen=511

Dari hal itu kita menemukan val/h dan val\*h sama-sama berukuran penuh (508 sampai 512 bit), berarti val tidak disamarkan dengan penjumlahan/perkalian/pembagian tunggal get\_h(i) secara langsung.

Oke setelah itu semua saya menyimpulkan beberapa hal. Karena semua hubungan eksak antara payload dan h(i) gagal (val-h, val^h, val/h, val\*h, dan selisih baris berurutan selalu berukuran 500 sampai 512 bit), get\_h(i) didefinisikan tetapi tidak dipakai di chall.py, dan h(i) hanya 256 bit sedangkan P 512 bit, saya berhipotesis c\_i \= x·h(i) \+ e\_i (mod P) dengan e\_i kecil (Hidden Number Problem), hanya untuk baris kelas A, karena tail terbagi dua kelompok simbol (811 baris \!@\#\$ dan 189 baris %^&\*) yang saya duga membedakan baris asli dari baris pengacau. Uji satu baris tidak cukup, karena c\_i/h(i) \= x \+ e\_i/h(i) dan suku kedua tampak acak 512 bit, jadi saya memakai dua baris kelas A untuk menghilangkan x: dari x ≡ (c\_j − e\_j)/h\_j didapat e\_i − w·e\_j ≡ s (mod P), dengan w \= h\_i·h\_j⁻¹ dan s \= c\_i − w·c\_j. Persamaan itu membentuk kisi 2D berbasis (P,0) dan (w,1), karena V \= (s − e\_i, −e\_j) adalah titik kisi yang jaraknya ke (s,0) hanya sebesar (e\_i, e\_j), sehingga (e\_i, e\_j) \= (s,0) − V dapat dicari dengan reduksi Gauss (setara LLL 2D) dan Babai rounding memakai Fraction, karena bilangan 512 bit melebihi presisi float.

Model saya anggap benar bila e\_i dan e\_j jauh di bawah 256 bit, karena bila salah, hasilnya acak sekitar 2^256. Setelah itu x \= (c\_j − e\_j)·h\_j⁻¹ mod P, lalu saya verifikasi pada seluruh 1000 baris: error kecil (paling banyak 160 bit) muncul tepat pada 811 baris kelas A, sedangkan 189 baris kelas B berukuran sekitar 500 bit, sehingga dugaan kelas terbukti. Terakhir, x diubah ke bytes big-endian dan terbaca menjadi flag

| solve.py \#\!/usr/bin/env python3 import hashlib from fractions import Fraction P \= 2\*\*512 \- 569 C \= "()\_+-={}\[\];:,.?¢™§¤µ±×÷©®°¶·¸º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ" D \= "\!@\#\$%^&\*\<\>\|\\\\" IDX \= {c: i for i, c in enumerate(C)} def decode(s: str) \-\> int:     n, mul \= 0, 1     for ch in s:         n \+= IDX\[ch\] \* mul         mul \*= len(C)     return n def get\_h(i: int) \-\> int:     return int(hashlib.sha256(str(i).encode()).hexdigest(), 16\) % P def dot(u, v) \-\> Fraction:     return u\[0\] \* v\[0\] \+ u\[1\] \* v\[1\] def norm2(u) \-\> Fraction:     return dot(u, u) def gauss\_reduce\_2d(v1, v2):     """Reduksi basis 2D dengan algoritma Gauss memakai Fraction."""     u \= (Fraction(v1\[0\]), Fraction(v1\[1\]))     v \= (Fraction(v2\[0\]), Fraction(v2\[1\]))     if norm2(u) \> norm2(v):         u, v \= v, u     while True:         mu \= round(dot(u, v) / norm2(u))         if mu \== 0:             break         v \= (v\[0\] \- mu \* u\[0\], v\[1\] \- mu \* u\[1\])         if norm2(v) \< norm2(u):             u, v \= v, u     return u, v def babai\_nearest\_plane\_2d(u, v, target):     """Babai rounding pada basis tereduksi (u, v) untuk mendekati target."""     \# Dekomposisi target \= alpha \* u \+ beta \* v pada basis (u, v)     det \= u\[0\] \* v\[1\] \- u\[1\] \* v\[0\]     tx, ty \= Fraction(target\[0\]), Fraction(target\[1\])     beta \= round((tx \* u\[1\] \- ty \* u\[0\]) / (-det)) if False else None     \# Solusi sistem linear: c1\*u0 \+ c2\*v0 \= tx ; c1\*u1 \+ c2\*v1 \= ty     c1 \= round((tx \* v\[1\] \- ty \* v\[0\]) / det)     c2 \= round((u\[0\] \* ty \- u\[1\] \* tx) / det)     lat\_pt \= (c1 \* u\[0\] \+ c2 \* v\[0\], c1 \* u\[1\] \+ c2 \* v\[1\])     \# target \- lat\_pt menghasilkan vektor error kecil     err\_x \= int(tx \- lat\_pt\[0\])     err\_y \= int(ty \- lat\_pt\[1\])     return err\_x, err\_y def solve\_pair(c\_list, h\_list, i: int, j: int):     hi, hj \= h\_list\[i\], h\_list\[j\]     ci, cj \= c\_list\[i\], c\_list\[j\]     \# w \= h\_i \* inv(h\_j) mod P     w \= (hi \* pow(hj, \-1, P)) % P     \# s \= (c\_i \- w \* c\_j) mod P     s \= (ci \- w \* cj) % P     \# Kisi {(a, b) : a \- w\*b \= 0 (mod P)} dibentuk oleh (P, 0\) dan (w, 1\)     u, v \= gauss\_reduce\_2d((P, 0), (w, 1))     \# Target (s, 0): titik kisi (a, b) memenuhi (a \- s) \- w\*(b \- 0\) \= a \- w\*b \- s     \# Jika (a, b) dekat (s, 0), maka (s \- a, 0 \- b) \= (e\_i, e\_j)     a, b \= babai\_nearest\_plane\_2d(u, v, (s, 0))     \# a, b di sini adalah (s \- lat\_x, 0 \- lat\_y)     \# Cek apakah a \- w\*b \== s (mod P):     if (a \- w \* b) % P \== s:         ei, ej \= a, b     else:         \# Jika titik kisi yang dikembalikan adalah lat\_pt langsung:         lat\_x, lat\_y \= s \- a, \-b         ei, ej \= s \- lat\_x, \-lat\_y     return ei, ej def recover\_x\_and\_verify(c\_list, h\_list, j: int, ej: int):     x \= ((c\_list\[j\] \- ej) \* pow(h\_list\[j\], \-1, P)) % P     \# Hitung residual e\_k \= (c\_k \- x \* h\_k) mod P (dalam bentuk signed kecil sekitar 0\)     small\_count \= 0     max\_bits \= 0     for k in range(len(c\_list)):         r \= (c\_list\[k\] \- x \* h\_list\[k\]) % P         if r \> P // 2:             r \-= P         bl \= abs(r).bit\_length()         if bl \< 256:             small\_count \+= 1         if bl \> max\_bits:             max\_bits \= bl     x\_bytes \= x.to\_bytes((x.bit\_length() \+ 7\) // 8, "big") if x else b""     return x, small\_count, max\_bits, x\_bytes def main():     raw \= open("ciphertext.txt", encoding="utf-8", newline="").read().split("\\r\\n")     lines \= \[l for l in raw if l\]     c\_list \= \[decode(line.rstrip(D)) for line in lines\]     h\_list \= \[get\_h(i) for i in range(len(lines))\]     for i, j in \[(0, 1), (10, 20)\]:         ei, ej \= solve\_pair(c\_list, h\_list, i, j)         print(f"Pair ({i}, {j}):")         print(f"  bit\_length(e\_{i}) \= {abs(ei).bit\_length()}, bit\_length(e\_{j}) \= {abs(ej).bit\_length()}")         if abs(ei).bit\_length() \< 256 and abs(ej).bit\_length() \< 256:             x, small\_count, max\_bits, x\_bytes \= recover\_x\_and\_verify(c\_list, h\_list, j, ej)             print(f"  Recovered x (hex): {hex(x)}")             print(f"  Rows with \|r\_k\| \< 256 bits: {small\_count}/{len(c\_list)} (max residual bits: {max\_bits})")             print(f"  x as big-endian bytes: {x\_bytes\!r}")             try:                 print(f"  x as UTF-8: {x\_bytes.decode('utf-8')\!r}")             except UnicodeDecodeError:                 pass if \_\_name\_\_ \== "\_\_main\_\_":     main() |
| :---- |

Flag: Gematik2026{l4tt1c3\_r3duc10n\_v5\_h1dd3n\_numb3r\_pr0bl3m} 