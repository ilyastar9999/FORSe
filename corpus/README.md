# FORSe test corpus

Data is not stored in git. `fetch.py` downloads everything listed in `manifest.tsv` into
`FORSE_CORPUS` (default `/srv/forse-corpus`), resumable (`curl -C -`), verifying size and
sha256 when the manifest has it.

```sh
python3 corpus/fetch.py                 # everything
python3 corpus/fetch.py ss:DC01-E01.zip # only selected ids
```

Layout under `/srv/forse-corpus/data/`:

- `szechuan/` — DFIRMadness "Szechuan Sauce" case001 (DC01 + DESKTOP-SDN1RPT): disk images
  (E01 zip), memory dumps, pagefile, pcap, autorunsc. Primary Windows acceptance case.
- `dc/` — Digital Corpora NPS images: `ntfs1-gen2.E01` (NTFS test image),
  `nps-2010-emails.E01`, `image.gen1.dmg` (HFS+), `ubnist1.gen3.raw` (ext3),
  `tracy-home-2012-07-16-final.E01` (Windows), `memdump.mem` (modern Windows memory,
  17.9 GB), `net-*.pcap.gz` (M57-Patents pcaps).
- `firmware/` — OpenWrt x86-64 squashfs image.
- `git/EVTX-ATTACK-SAMPLES/` — ATT&CK EVTX samples for Sigma/rule tests.

License/notes: Digital Corpora images are released for education/research; Szechuan Sauce
is a public DFIR training case (DFIRMadness); OpenWrt is GPL firmware image; EVTX-ATTACK-
SAMPLES is a public GitHub repo. Do not redistribute the corpora from this repo.
