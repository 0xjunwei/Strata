// In-memory selections have no HTTP response. Accept only the two bounded
// export types and keep destination selection entirely in the native window.
#import <Foundation/Foundation.h>

static NSData *localExportData(id message) {
    if (![message isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *body = message;
    if (body.count != 3 || ![@[@"time-comparison", @"memory-range"] containsObject:body[@"name"] ?: NSNull.null] ||
        ![@[@"json", @"csv"] containsObject:body[@"format"] ?: NSNull.null]) return nil;
    NSString *text = body[@"text"];
    NSUInteger limit = 16 * 1024 * 1024;
    if (![text isKindOfClass:NSString.class] || !text.length || text.length > limit ||
        [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > limit) return nil;
    BOOL pair = [body[@"name"] isEqual:@"time-comparison"];
    if ([body[@"format"] isEqual:@"csv"]) {
        if (![text hasPrefix:pair ? @"\uFEFFposition,case,case_title,id," : @"\uFEFFsource,sha256,file_size,layout,"]) return nil;
    } else if (![text hasPrefix:pair ? @"{\n  \"difference_seconds\":" : @"{\n  \"source\":"]) {
        return nil;
    }
    return [text dataUsingEncoding:NSUTF8StringEncoding];
}

static BOOL writeLocalExport(NSData *bytes, NSURL *file, NSString *format) {
    if (!file.isFileURL || ![file.pathExtension.lowercaseString isEqual:format]) return NO;
    // Recheck at creation time, even after the save panel accepted the URL.
    return [bytes writeToURL:file options:NSDataWritingWithoutOverwriting error:NULL];
}
