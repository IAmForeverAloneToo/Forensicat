"""Write a volume's $MFT, $LogFile and change journal (as $UsnJrnl_$J) to a directory, read
with dfir_ntfs. Test tooling only, for machines without The Sleuth Kit.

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
    mft = MFT.MasterFileTableParser(fs)

    def write(number, stream, name):
        a = next(a for a in mft.get_file_record_by_number(number).attributes(True)
                 if a.type_code == 0x80 and a.name == stream)
        src = MFT.FragmentedFile(f, offset, fs.cluster_size, a.data_runs, a.file_size)
        src.seek(0)
        with open(os.path.join(out, name), "wb") as g:
            g.write(src.read(a.file_size))
        print(name, a.file_size, "bytes")

    def names(number):
        try:
            return [a.value_decoded().get_file_name() for a in mft.get_file_record_by_number(number).attributes()
                    if a.type_code == 0x30]
        except (MFT.MasterFileTableException, MFT.FileRecordSegmentException):
            return []

    write(0, None, "$MFT")
    write(2, None, "$LogFile")
    # among the first records: Windows makes the journal's file when the volume is new
    journal = next((n for n in range(24, 200) if "$UsnJrnl" in names(n)), None)
    if journal is not None:
        write(journal, "$J", "$UsnJrnl_$J")
