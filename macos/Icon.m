// Draw the STRATA mark in sRGB at each Finder and Dock display scale.
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ImageIO/ImageIO.h>

static NSData *icon(size_t size) {
    CGColorSpaceRef rgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef c = CGBitmapContextCreate(NULL, size, size, 8, 0, rgb, kCGImageAlphaPremultipliedLast);
    if (!c) return nil;
    CGContextScaleCTM(c, size / 1024.0, size / 1024.0);

    CGPathRef tile = CGPathCreateWithRoundedRect(CGRectMake(100, 100, 824, 824), 186, 186, NULL);
    CGContextSaveGState(c);
    CGContextSetShadow(c, CGSizeMake(0, -10), 24);
    CGContextSetRGBFillColor(c, 0.09, 0.17, 0.25, 1);
    CGContextAddPath(c, tile);
    CGContextFillPath(c);
    CGContextRestoreGState(c);
    CGContextAddPath(c, tile);
    CGContextClip(c);
    CGContextSetRGBStrokeColor(c, 1, 1, 1, 0.12);
    CGContextSetLineWidth(c, 5);
    CGContextAddPath(c, tile);
    CGContextStrokePath(c);

    // Draw three offset planes on a common 32-unit grid, from top to bottom.
    CGContextTranslateCTM(c, 212, 832);
    CGContextScaleCTM(c, 20, -20);
    const int colors[][3] = {{244,247,251}, {180,198,217}, {129,156,184}};
    for (int i=0; i<3; i++) {
        CGFloat x = 8 - 2*i, y = 4 + 9*i;
        CGContextSetRGBFillColor(c, colors[i][0]/255., colors[i][1]/255., colors[i][2]/255., 1);
        CGContextMoveToPoint(c, x, y);
        CGContextAddLineToPoint(c, x + 22, y);
        CGContextAddLineToPoint(c, x + 18, y + 6);
        CGContextAddLineToPoint(c, x - 4, y + 6);
        CGContextClosePath(c);
        CGContextFillPath(c);
    }
    CGImageRef image = CGBitmapContextCreateImage(c);
    NSMutableData *data = [NSMutableData data];
    CGImageDestinationRef png = CGImageDestinationCreateWithData((__bridge CFMutableDataRef)data, CFSTR("public.png"), 1, NULL);
    if (!png) return nil;
    CGImageDestinationAddImage(png, image, NULL);
    BOOL ok = CGImageDestinationFinalize(png);
    CFRelease(png);
    CGImageRelease(image);
    CGPathRelease(tile);
    CGContextRelease(c);
    CGColorSpaceRelease(rgb);
    return ok ? data : nil;
}

static NSData *chunk(NSString *tag, NSData *data) {
    NSMutableData *result = [[tag dataUsingEncoding:NSASCIIStringEncoding] mutableCopy];
    uint32_t length = CFSwapInt32HostToBig((uint32_t)data.length + 8);
    [result appendBytes:&length length:4];
    [result appendData:data];
    return result;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 2) return 1;
        // ICNS uses a four-character tag and a big-endian length for each PNG.
        NSArray *tags = @[@"icp4", @"icp5", @"ic07", @"ic08", @"ic09",
                          @"ic11", @"ic12", @"ic13", @"ic14", @"ic10"];
        unsigned pixels[] = {16,32,128,256,512, 32,64,256,512,1024};
        NSMutableData *items = [NSMutableData data];
        for (NSUInteger i = 0; i < tags.count; i++) {
            NSData *image = icon(pixels[i]);
            if (!image) return 1;
            [items appendData:chunk(tags[i], image)];
        }
        return [chunk(@"icns", items) writeToFile:@(argv[1]) atomically:YES] ? 0 : 1;
    }
}
