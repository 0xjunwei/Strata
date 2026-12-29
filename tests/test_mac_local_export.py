"""Compile the actual selection writer on macOS, using only disposable synthetic files."""
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("xcrun"), "requires the macOS SDK")
class MacSelectionExport(unittest.TestCase):
    def test_validation_and_exclusive_save(self):
        include = Path(__file__).resolve().parents[1] / "macos"
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "check.m").write_text(CHECK, encoding="utf-8")
            for cmd in (["xcrun", "clang", "-fobjc-arc", "-framework", "Foundation", "-I", str(include),
                         "check.m", "-o", "check"], ["./check"]):
                with (root / "build.log").open("w+b") as log:
                    result = subprocess.run(cmd, cwd=root, stderr=subprocess.STDOUT, stdout=log, timeout=90)
                    log.seek(0)
                    self.assertEqual(result.returncode, 0, log.read(1200).decode("utf-8", "replace"))
            self.assertEqual((root / "sample.csv").read_bytes(),
                             "\ufeffposition,case,case_title,id,\r\n1,A,Ω,1,\r\n".encode())


CHECK = r'''
#import "LocalExport.h"
int main(void) {
    @autoreleasepool {
        NSString *text = @"\uFEFFposition,case,case_title,id,\r\n1,A,Ω,1,\r\n";
        NSDictionary *valid = @{@"name":@"time-comparison", @"format":@"csv", @"text":text};
        NSData *bytes = localExportData(valid);
        if (!bytes || localExportData(@[]) || localExportData(@{})) return 1;
        for (NSDictionary *bad in @[@{@"name":@"../x"}, @{@"format":@"html"},
                                    @{@"path":@"sample.csv"}, @{@"text":@123}, @{@"text":NSNull.null},
                                    @{@"text":@"invalid"}, @{@"format":@"json"}, @{@"name":@"memory-range"}]) {
            NSMutableDictionary *body = valid.mutableCopy;
            [body addEntriesFromDictionary:bad];
            if (localExportData(body)) return 2;
        }
        NSString *large = [text stringByPaddingToLength:9000000 withString:@"Ω" startingAtIndex:0];
        if (localExportData(@{@"name":@"time-comparison", @"format":@"csv", @"text":large})) return 3;
        if (!localExportData(@{@"name":@"time-comparison", @"format":@"json",
                               @"text":@"{\n  \"difference_seconds\":null}"})) return 4;
        if (!localExportData(@{@"name":@"memory-range", @"format":@"json",
                               @"text":@"{\n  \"source\":\"Synthetic\"}"})) return 5;
        if (!localExportData(@{@"name":@"memory-range", @"format":@"csv",
                               @"text":@"\uFEFFsource,sha256,file_size,layout,selection\r\n"})) return 6;
        NSURL *dest = [NSURL fileURLWithPath:@"sample.csv"];
        if (writeLocalExport(bytes, dest, @"json") || !writeLocalExport(bytes, dest, @"csv")) return 7;
        if (writeLocalExport([NSData data], dest, @"csv")) return 8;
        if (![NSFileManager.defaultManager createSymbolicLinkAtPath:@"alias.csv"
              withDestinationPath:@"sample.csv" error:NULL]) return 9;
        if (writeLocalExport([NSData data], [NSURL fileURLWithPath:@"alias.csv"], @"csv")) return 10;
    }
    return 0;
}
'''
