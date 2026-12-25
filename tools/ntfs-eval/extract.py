"""Write a volume's $MFT and $LogFile to a directory, read with dfir_ntfs. Test tooling
only, for machines without The Sleuth Kit.

usage: python -I tools/ntfs-eval/extract.py <dfir_ntfs checkout> <raw image> <volume offset> <dir>
"""
import os
import sys

sys.path.insert(0, sys.argv[1])
from dfir_ntfs import MFT  # noqa: E402

image, offset, out = sys.argv[2], int(sys.argv[3]), sys.argv[4]
os.makedirs(out, exist_ok=True)
with open(image, "rb") as f:
    fs = MFT.FileSystemParser(f, offset)
    for number, name in ((0, "$MFT"), (2, "$LogFile")):
        record = MFT.MasterFileTableParser(fs).get_file_record_by_number(number)
        a = next(a for a in record.attributes(True) if a.type_code == 0x80 and a.name is None)
        src = MFT.FragmentedFile(f, offset, fs.cluster_size, a.data_runs, a.file_size)
        src.seek(0)
        with open(os.path.join(out, name), "wb") as g:
            g.write(src.read(a.file_size))
        print(name, a.file_size, "bytes")
