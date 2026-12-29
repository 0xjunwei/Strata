// Native shell for the embedded or development STRATA engine. The server stays on loopback.
#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>
#import <signal.h>
#import "LocalExport.h"

static NSOpenPanel *picker(NSString *mode) {
    NSDictionary *titles = @{@"image": @"Choose a disk image",
                             @"memory": @"Choose a memory capture or firewall log",
                             @"case": @"Open a STRATA case",
                             @"directory": @"Choose where to save the case",
                             @"folder": @"Choose an extracted evidence folder"};
    if (![mode isKindOfClass:NSString.class] || !titles[mode]) return nil;
    NSOpenPanel *panel = NSOpenPanel.openPanel;
    BOOL directory = [mode isEqual:@"directory"] || [mode isEqual:@"folder"];
    panel.title = titles[mode];
    panel.prompt = directory ? @"Choose" : @"Open";
    panel.canChooseDirectories = directory;
    panel.canChooseFiles = !directory;
    panel.canCreateDirectories = [mode isEqual:@"directory"];
    panel.allowsMultipleSelection = NO;
    panel.resolvesAliases = NO;
    if ([mode isEqual:@"image"]) {
        panel.message = @"Select a raw disk, the first .E01 segment, a VMDK disk or descriptor, or a ZIP containing one raw or flat VMDK disk.";
    } else if ([mode isEqual:@"case"]) {
        panel.message = @"Choose an existing STRATA SQLite case.";
    } else {
        panel.message = titles[mode];
    }
    return panel;
}

static void setupMenu(void) {
    NSMenu *bar = [NSMenu new];
    NSMenu *app = [NSMenu new];
    [bar addItemWithTitle:@"STRATA" action:nil keyEquivalent:@""].submenu = app;
    [app addItemWithTitle:@"About STRATA" action:@selector(orderFrontStandardAboutPanel:) keyEquivalent:@""];
    [app addItem:NSMenuItem.separatorItem];
    [app addItemWithTitle:@"Hide STRATA" action:@selector(hide:) keyEquivalent:@"h"];
    [app addItemWithTitle:@"Quit STRATA" action:@selector(terminate:) keyEquivalent:@"q"];
    NSMenu *file = [[NSMenu alloc] initWithTitle:@"File"];
    [bar addItemWithTitle:@"File" action:nil keyEquivalent:@""].submenu = file;
    [file addItemWithTitle:@"Close" action:@selector(performClose:) keyEquivalent:@"w"];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
    [bar addItemWithTitle:@"Edit" action:nil keyEquivalent:@""].submenu = edit;
    [edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
    [edit addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
    [edit addItem:NSMenuItem.separatorItem];
    [edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    NSMenu *view = [[NSMenu alloc] initWithTitle:@"View"];
    [bar addItemWithTitle:@"View" action:nil keyEquivalent:@""].submenu = view;
    [view addItemWithTitle:@"Zoom In" action:@selector(increasePageSize:) keyEquivalent:@"+"];
    [view addItemWithTitle:@"Zoom Out" action:@selector(decreasePageSize:) keyEquivalent:@"-"];
    [view addItemWithTitle:@"Actual Size" action:@selector(resetPageSize:) keyEquivalent:@"0"];
    for (NSMenuItem *item in view.itemArray) item.target = NSApp.delegate;
    NSApp.mainMenu = bar;
}

@interface Launcher : NSObject <NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandlerWithReply, WKDownloadDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) WKWebView *web;
@property(nonatomic, strong) NSTask *server;
@property(nonatomic, strong) NSURL *base;
@property(nonatomic) BOOL importing;
@property(nonatomic) BOOL closing;
@property(nonatomic) BOOL failed;
@end

@implementation Launcher

- (void)increasePageSize:(id)sender {
    self.web.pageZoom = MIN(2.0, self.web.pageZoom + 0.1);
}

- (void)decreasePageSize:(id)sender {
    self.web.pageZoom = MAX(0.8, self.web.pageZoom - 0.1);
}

- (void)resetPageSize:(id)sender {
    self.web.pageZoom = 1.0;
}

- (void)fail:(NSString *)reason {
    if (self.failed || self.closing) return;
    self.failed = YES;
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"STRATA could not open the case manager";
    alert.informativeText = reason;
    [alert addButtonWithTitle:@"Quit"];
    [alert runModal];
    self.importing = NO;
    [NSApp terminate:nil];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    setupMenu();
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 1180, 792)
        styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable |
                  NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;
    self.window.title = @"STRATA · Digital Forensics Workbench";
    self.window.minSize = NSMakeSize(760, 520);
    self.window.backgroundColor = [NSColor colorWithSRGBRed:0.96 green:0.97 blue:0.96 alpha:1];
    [self.window center];
    [self.window setFrameAutosaveName:@"STRATAMainWindow"];
    NSProgressIndicator *progress = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(0, 0, 28, 28)];
    progress.style = NSProgressIndicatorStyleSpinning;
    progress.translatesAutoresizingMaskIntoConstraints = NO;
    [self.window.contentView addSubview:progress];
    [progress.centerXAnchor constraintEqualToAnchor:self.window.contentView.centerXAnchor].active = YES;
    [progress.centerYAnchor constraintEqualToAnchor:self.window.contentView.centerYAnchor].active = YES;
    [progress startAnimation:nil];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

#if STRATA_BUNDLED
    NSURL *root = NSBundle.mainBundle.resourceURL;
    NSURL *python = [root URLByAppendingPathComponent:@"engine/strata-engine"];
    if (![NSFileManager.defaultManager isExecutableFileAtPath:python.path]) {
        [self fail:@"The embedded STRATA engine is missing. Extract the complete application again."];
        return;
    }
#else
    NSURL *root = NSBundle.mainBundle.bundleURL.URLByDeletingLastPathComponent;
    NSURL *python = [root URLByAppendingPathComponent:@".venv/bin/python"];
    if (![NSFileManager.defaultManager isExecutableFileAtPath:python.path] ||
        ![NSFileManager.defaultManager fileExistsAtPath:[root URLByAppendingPathComponent:@"strata/__main__.py"].path]) {
        [self fail:@"Keep STRATA.app beside the strata folder and its .venv. If the Python environment is missing, follow the setup instructions in README.md."];
        return;
    }
#endif

    self.server = [NSTask new];
    self.server.executableURL = python;
    self.server.currentDirectoryURL = root;
    NSMutableDictionary *environment = [NSProcessInfo.processInfo.environment mutableCopy];
    [environment removeObjectsForKeys:@[@"PYTHONHOME", @"PYTHONPATH"]];
#if STRATA_BUNDLED
    self.server.arguments = @[@"gui", @"--no-browser", @"--port", @"0"];
    environment[@"STRATA_STANDALONE"] = @"1";
    environment[@"PYINSTALLER_RESET_ENVIRONMENT"] = @"1";
#else
    self.server.arguments = @[@"-m", @"strata", @"gui", @"--no-browser", @"--port", @"0"];
#endif
    environment[@"PYTHONUNBUFFERED"] = @"1";
    environment[@"PYTHONNOUSERSITE"] = @"1";
    self.server.environment = environment;
    NSPipe *output = NSPipe.pipe;
    self.server.standardOutput = output;
    self.server.standardInput = NSFileHandle.fileHandleWithNullDevice;
    __weak Launcher *weakSelf = self;
    self.server.terminationHandler = ^(NSTask * __unused task) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Launcher *owner = weakSelf;
            if (owner.closing) {
                [NSApp replyToApplicationShouldTerminate:YES];
            } else {
                [owner fail:@"The local case server stopped. Reopen STRATA. If the problem persists, check the installation."];
            }
        });
    };
    NSError *error = nil;
    if (![self.server launchAndReturnError:&error]) {
        [self fail:error.localizedDescription];
        return;
    }

    // Read just a single bounded launch line. Never load a URL supplied by an image.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        FILE *stream = fdopen(dup(output.fileHandleForReading.fileDescriptor), "r");
        if (!stream) return;
        char line[512];
        if (fgets(line, sizeof line, stream)) {
            NSString *url = [@(line) stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf load:url]; });
        }
        while (fgets(line, sizeof line, stream)) {}  // Drain further output without logging case data.
        fclose(stream);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (!weakSelf.base) [weakSelf fail:@"The local server did not start within 30 seconds. Check the installation and reopen STRATA."];
    });
}

- (void)load:(NSString *)url {
    if (self.closing || self.failed) return;
    NSString *pattern = @"^http://127\\.0\\.0\\.1:[0-9]{1,5}/[A-Za-z0-9_-]{16,128}/$";
    if (!url || [url rangeOfString:pattern options:NSRegularExpressionSearch].location == NSNotFound) {
        [self fail:@"The local server did not return a valid STRATA address."];
        return;
    }
    self.base = [NSURL URLWithString:url];
    WKWebViewConfiguration *config = [WKWebViewConfiguration new];
    config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    for (NSString *name in @[@"pick", @"importing", @"saveSelection"]) {
        [config.userContentController addScriptMessageHandlerWithReply:self contentWorld:WKContentWorld.pageWorld name:name];
    }
    self.web = [[WKWebView alloc] initWithFrame:self.window.contentView.bounds configuration:config];
    self.web.navigationDelegate = self;
    self.web.UIDelegate = self;
    [self.web loadRequest:[NSURLRequest requestWithURL:self.base]];
}

- (BOOL)trusted:(NSURL *)url {
    return self.base && [url.absoluteString hasPrefix:self.base.absoluteString] &&
           [url.standardizedURL.absoluteString hasPrefix:self.base.absoluteString];
}

// Limit the HTML file input to one explicitly selected local indicator list.
- (void)webView:(WKWebView *)webView runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
    initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(NSArray<NSURL *> *))completion {
    if (!frame.isMainFrame || ![self trusted:frame.request.URL] || self.window.attachedSheet) {
        completion(nil);
        return;
    }
    NSOpenPanel *panel = NSOpenPanel.openPanel;
    panel.title = @"Import indicators";
    panel.message = @"Select a UTF-8 CSV or text list up to 128 KiB.";
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = NO;
    panel.resolvesAliases = NO;
    panel.allowedFileTypes = @[@"csv", @"txt"];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        completion(result == NSModalResponseOK ? panel.URLs : nil);
    }];
}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
    decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    BOOL allow = action.targetFrame.isMainFrame && [self trusted:action.request.URL];
    if (@available(macOS 11.3, *)) {
        if (allow && action.shouldPerformDownload) {
            decisionHandler(WKNavigationActionPolicyDownload);
            return;
        }
    }
    decisionHandler(allow ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationResponse:(WKNavigationResponse *)response
    decisionHandler:(void (^)(WKNavigationResponsePolicy))decisionHandler {
    if (!response.isForMainFrame || ![self trusted:response.response.URL]) {
        decisionHandler(WKNavigationResponsePolicyCancel);
        return;
    }
    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response.response;
    if (@available(macOS 11.3, *)) {
        if ([[http valueForHTTPHeaderField:@"Content-Disposition"].lowercaseString hasPrefix:@"attachment"]) {
            decisionHandler(WKNavigationResponsePolicyDownload);
            return;
        }
    }
    decisionHandler(WKNavigationResponsePolicyAllow);
}

- (void)webView:(WKWebView *)webView navigationAction:(WKNavigationAction *)action
    didBecomeDownload:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    download.delegate = self;
}

- (void)webView:(WKWebView *)webView navigationResponse:(WKNavigationResponse *)response
    didBecomeDownload:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    download.delegate = self;
}

- (void)download:(WKDownload *)download willPerformHTTPRedirection:(NSHTTPURLResponse *)response
    newRequest:(NSURLRequest *)request decisionHandler:(void (^)(WKDownloadRedirectPolicy))decision
    API_AVAILABLE(macos(11.3)) {
    decision(WKDownloadRedirectPolicyCancel);
}

- (void)exportError:(NSString *)message {
    if (self.closing || self.window.attachedSheet) return;
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"Could not save the export";
    alert.informativeText = message;
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}

- (void)download:(WKDownload *)download decideDestinationUsingResponse:(NSURLResponse *)response
    suggestedFilename:(NSString *)filename completionHandler:(void (^)(NSURL *))completion
    API_AVAILABLE(macos(11.3)) {
    if (![self trusted:response.URL] || ![response isKindOfClass:NSHTTPURLResponse.class] ||
        [(NSHTTPURLResponse *)response statusCode] != 200 || self.window.attachedSheet) {
        completion(nil);
        [self exportError:@"Check the selected filters and try again."];
        return;
    }
    NSString *ext = filename.pathExtension.lowercaseString;
    if (![@[@"csv", @"json", @"html"] containsObject:ext]) {
        completion(nil);
        [self exportError:@"Choose a CSV, JSON or HTML export."];
        return;
    }
    NSSavePanel *panel = NSSavePanel.savePanel;
    panel.title = @"Export STRATA records";
    panel.canCreateDirectories = YES;
    panel.allowedFileTypes = @[ext];
    panel.nameFieldStringValue = filename.lastPathComponent;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        NSURL *dest = result == NSModalResponseOK ? panel.URL : nil;
        if (dest && [NSFileManager.defaultManager fileExistsAtPath:dest.path]) {
            completion(nil);
            [self exportError:@"Choose a new filename to keep the existing file intact."];
            return;
        }
        completion(dest);
    }];
}

- (void)download:(WKDownload *)download didFailWithError:(NSError *)error resumeData:(NSData *)data
    API_AVAILABLE(macos(11.3)) {
    if (error.code != NSURLErrorCancelled) [self exportError:error.localizedDescription];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    self.window.contentView = webView;
    [self.window makeFirstResponder:webView];
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    // Converting a navigation to a download can interrupt the provisional load.
    if (error.code == NSURLErrorCancelled ||
        ([error.domain isEqual:@"WebKitErrorDomain"] && error.code == 102)) return;
    [self fail:error.localizedDescription];
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    if (!self.closing) [webView reload];
}

- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message
                replyHandler:(void (^)(id, NSString *))reply {
    if (!message.frameInfo.isMainFrame || message.webView != self.web || ![self trusted:message.frameInfo.request.URL] ||
        ![self trusted:self.web.URL]) {
        reply(nil, @"Unavailable outside STRATA.");
        return;
    }
    if ([message.name isEqual:@"importing"] && [message.body isKindOfClass:NSNumber.class]) {
        self.importing = [message.body boolValue];
        reply(nil, nil);
        return;
    }
    if ([message.name isEqual:@"saveSelection"]) {
        NSData *bytes = localExportData(message.body);
        if (!bytes || self.closing || self.window.attachedSheet) {
            reply(nil, @"Selection export unavailable.");
            return;
        }
        NSDictionary *body = message.body;
        NSString *ext = body[@"format"];
        NSSavePanel *panel = NSSavePanel.savePanel;
        panel.title = @"Export STRATA selection";
        panel.message = @"Choose a new filename. Source citations may contain sensitive information.";
        panel.canCreateDirectories = YES;
        panel.allowedFileTypes = @[ext];
        panel.nameFieldStringValue = [NSString stringWithFormat:@"STRATA-%@.%@", body[@"name"], ext];
        [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
            if (result != NSModalResponseOK) {
                reply(@NO, nil);
            } else if ([self trusted:self.web.URL] && !self.closing && writeLocalExport(bytes, panel.URL, ext)) {
                reply(@YES, nil);
            } else {
                reply(nil, @"Choose a new filename in a writable location.");
            }
        }];
        return;
    }
    NSOpenPanel *panel = [message.name isEqual:@"pick"] ? picker(message.body) : nil;
    if (!panel || self.window.attachedSheet) {
        reply(nil, @"File selection unavailable.");
        return;
    }
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        reply(result == NSModalResponseOK ? panel.URL.path : @"", nil);
    }];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    [NSApp terminate:nil];
    return NO;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    if (self.closing) return NSTerminateLater;
    if (self.importing) {
        NSAlert *prompt = [NSAlert new];
        prompt.messageText = @"An import is running";
        prompt.informativeText = @"Quitting now will interrupt the current import. The source evidence will stay unchanged.";
        [prompt addButtonWithTitle:@"Keep Importing"];
        [prompt addButtonWithTitle:@"Stop and Quit"];
        if ([prompt runModal] != NSAlertSecondButtonReturn) return NSTerminateCancel;
    }
    self.closing = YES;
    if (!self.server.running) return NSTerminateNow;
    [self.server terminate];
    // Let Python unwind its importer and remove temporary data before exiting.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (self.server.running) kill(self.server.processIdentifier, SIGKILL);
    });
    return NSTerminateLater;
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        if (argc == 3 && !strcmp(argv[1], "--pick")) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
            NSOpenPanel *panel = picker(@(argv[2]));
            if (!panel) return 2;
            [NSApp activateIgnoringOtherApps:YES];
            NSString *path = [panel runModal] == NSModalResponseOK ? panel.URL.path : @"";
            NSData *result = [NSJSONSerialization dataWithJSONObject:path options:NSJSONWritingFragmentsAllowed error:nil];
            if (!result) return 1;
            fwrite(result.bytes, 1, result.length, stdout);
            fputc('\n', stdout);
            return 0;
        }
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) Launcher *delegate = [Launcher new];
        NSApp.delegate = delegate;
        [NSApp run];
        return 0;
    }
}
