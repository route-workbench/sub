import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

// The news brief and this app share the SDK's Material components.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';

@JS('subscriptionPanel.convert')
external JSPromise<BrowserResult> convert(JSString input, JSFunction progress);

@JS('subscriptionPanel.chooseFile')
external JSPromise<BrowserResult> chooseFile();

@JS('subscriptionPanel.cancel')
external void cancel();

@JS('subscriptionPanel.download')
external void download(JSString name, JSString content);

@JS('subscriptionPanel.usesCompanion')
external bool usesCompanion();

@JS('subscriptionPanel.downloadCompanion')
external void downloadCompanion();

extension type BrowserResult(JSObject _) implements JSObject {
  external String? get error;
  external int? get source;
  external int? get recordCount;
  external String? get text;
  external String? get name;
  external String? get mihomo;
  external String? get singbox;
  external int? get nodes;
  external int? get rules;
  external int? get skippedPlaceholders;
  external bool? get hasNodeProviders;
  external String? get mainGroup;
  external String? get autoGroup;
  external JSArray<JSString>? get missingGroups;
}

const seed = Color(0xff9bd553);

ThemeData panelTheme(Brightness brightness) {
  final dark = brightness == Brightness.dark;
  final colors = ColorScheme.fromSeed(seedColor: seed, brightness: brightness);
  return ThemeData(
    useMaterial3: true,
    colorScheme: colors.copyWith(
      surface: dark ? const Color(0xff222c20) : const Color(0xfffdfefb),
    ),
    scaffoldBackgroundColor: dark
        ? const Color(0xff171d15)
        : const Color(0xfff6faef),
    fontFamily: 'Fieldnote Sans',
    inputDecorationTheme: const InputDecorationTheme(
      border: OutlineInputBorder(
        borderRadius: BorderRadius.all(Radius.circular(14)),
      ),
      filled: true,
    ),
  );
}

void main() {
  WidgetsFlutterBinding.ensureInitialized().ensureSemantics();
  runApp(
    MaterialApp(
      title: '订阅转换面板',
      debugShowCheckedModeBanner: false,
      themeMode: ThemeMode.system,
      theme: panelTheme(Brightness.light),
      darkTheme: panelTheme(Brightness.dark),
      home: const Panel(),
    ),
  );
}

class Panel extends StatefulWidget {
  const Panel({super.key});

  @override
  State<Panel> createState() => _PanelState();
}

class _PanelState extends State<Panel> {
  final urls = TextEditingController();
  final content = TextEditingController();
  final manual = TextEditingController();
  final resultsKey = GlobalKey();
  final focus = FocusNode();
  String tls = 'insecure';
  String? importedText;
  String? importedName;
  String? notice;
  BrowserResult? result;
  bool busy = false;
  bool failed = false;
  bool pasteOpen = false;
  bool manualOpen = false;
  late final bool companion = usesCompanion();

  @override
  void dispose() {
    cancel();
    urls.dispose();
    content.dispose();
    manual.dispose();
    focus.dispose();
    super.dispose();
  }

  String errorMessage(BrowserResult value) {
    final detail = switch (value.error) {
      'UPSTREAM_UNAVAILABLE' => '浏览器无法读取此链接。订阅商可能限制了跨站读取，请下载原订阅文件后导入。',
      'COMPANION_UNAVAILABLE' => '本机组件未连接。请重新启动组件，并用本机连接页的按钮打开面板。',
      'UPSTREAM_URL_INVALID' ||
      'UPSTREAM_HOST_DENIED' => '请输入使用公开域名的 HTTPS 订阅链接。',
      'TIMEOUT' => '这次转换等待超时，可以重试或导入已下载的原订阅。',
      'EMPTY' || 'NO_NODES' => '请粘贴订阅链接、导入文件或输入节点内容。',
      'TOO_MANY_URLS' => '一次最多读取五条订阅链接。',
      'GROUP_HAS_NO_ELIGIBLE_NODES' => '至少一个自动组缺少符合筛选条件的节点，请补充对应地区的节点。',
      'NODE_NAME_COLLISION' => '节点重名，或名称与策略组冲突，请调整后重试。',
      'BODY_TOO_LARGE' => '订阅内容超过大小限制，请分批导入或减少节点。',
      'SUBSCRIPTION_IS_WEBPAGE' => '该链接返回的是网页，请使用节点订阅链接或导入订阅文件。',
      'SUBSCRIPTION_PLACEHOLDERS' =>
        '本次读到的 ${value.recordCount ?? 0} 条记录均为占位节点。Windows 可以用本机兼容组件读取原链接，也可以直接导入含实际节点的原订阅文件。',
      'EXTERNAL_NODE_PROVIDERS' =>
        '这份配置引用了单独的节点提供器。请在客户端更新订阅后导出含实际节点的配置，再导入面板。',
      'CANCELLED' => '已取消，输入仍保留。',
      _ => '订阅中可能有暂不支持的格式或节点参数。可尝试服务商提供的 Mihomo 格式。',
    };
    final source = value.source;
    return [
      detail,
      if (source != null) '第 $source 条链接。',
      if (value.error != 'CANCELLED') '（${value.error}）',
    ].join(' ');
  }

  Future<void> importFile() async {
    final file = await chooseFile().toDart;
    if (!mounted || busy) return;
    if (file.error != null) {
      setState(() {
        notice = errorMessage(file);
        failed = true;
      });
    } else if (file.text != null) {
      setState(() {
        importedText = file.text;
        importedName = file.name;
        notice = null;
        result = null;
      });
    }
  }

  Future<void> generate() async {
    if (busy) return;
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      failed = false;
      result = null;
      notice = '正在准备转换';
    });
    try {
      final response = await convert(
        jsonEncode({
          'urls': urls.text,
          'documents': [if (importedText != null) importedText, content.text],
          'manual': manual.text,
          'tls': tls,
        }).toJS,
        ((JSString message) {
          if (mounted && busy) setState(() => notice = message.toDart);
        }).toJS,
      ).toDart;
      if (!mounted) return;
      setState(() {
        if (response.error != null) {
          notice = errorMessage(response);
          failed = response.error != 'CANCELLED';
        } else {
          result = response;
          notice = null;
          clearInputs();
        }
        busy = false;
      });
      if (result != null)
        WidgetsBinding.instance.addPostFrameCallback((_) {
          final target = resultsKey.currentContext;
          if (target != null)
            unawaited(
              Scrollable.ensureVisible(
                target,
                duration: const Duration(milliseconds: 250),
              ),
            );
        });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        busy = false;
        failed = true;
        notice = '无法生成配置，请刷新面板后重试。';
      });
    }
  }

  void clearInputs() {
    urls.clear();
    content.clear();
    manual.clear();
    importedText = null;
    importedName = null;
  }

  Widget card(BuildContext context, List<Widget> children) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      decoration: BoxDecoration(
        color: colors.surface,
        border: Border.all(color: colors.outlineVariant),
        borderRadius: BorderRadius.circular(22),
      ),
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: children,
      ),
    );
  }

  Widget field(
    TextEditingController controller,
    String label, {
    String? hint,
    FocusNode? node,
  }) {
    return TextField(
      controller: controller,
      focusNode: node,
      enabled: !busy,
      minLines: 3,
      maxLines: 5,
      autocorrect: false,
      enableSuggestions: false,
      keyboardType: TextInputType.multiline,
      decoration: InputDecoration(
        labelText: label,
        hintText: hint,
        alignLabelWithHint: true,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final muted = theme.textTheme.bodyMedium?.copyWith(
      color: colors.onSurfaceVariant,
      height: 1.5,
    );
    final actionStyle = FilledButton.styleFrom(minimumSize: const Size(0, 49));
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 960),
            child: LayoutBuilder(
              builder: (context, bounds) {
                final wide = bounds.maxWidth >= 760;
                final import = card(context, [
                  Text('导入订阅', style: theme.textTheme.titleLarge),
                  const SizedBox(height: 14),
                  field(urls, 'HTTPS 订阅链接', hint: '每行一条，最多五条', node: focus),
                  const SizedBox(height: 10),
                  Text(
                    companion
                        ? '本机兼容模式已启用。粘贴原链接后可直接生成。'
                        : '若链接只返回占位节点，可使用 Windows 本机兼容组件，或导入原订阅文件。',
                    style: muted,
                  ),
                  if (!companion)
                    TextButton(
                      onPressed: busy ? null : () => downloadCompanion(),
                      child: const Text('下载 Windows 兼容组件'),
                    ),
                  const SizedBox(height: 14),
                  OutlinedButton(
                    onPressed: busy ? null : importFile,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(0, 46),
                    ),
                    child: const Text('选择订阅文件'),
                  ),
                  if (importedName case final name?)
                    ListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(
                        name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      subtitle: const Text('文件已导入'),
                      trailing: TextButton(
                        onPressed: busy
                            ? null
                            : () => setState(() {
                                importedName = null;
                                importedText = null;
                              }),
                        child: const Text('移除'),
                      ),
                    ),
                  TextButton(
                    onPressed: busy
                        ? null
                        : () => setState(() => pasteOpen = !pasteOpen),
                    child: Text(pasteOpen ? '收起订阅内容' : '粘贴订阅内容'),
                  ),
                  if (pasteOpen)
                    field(content, '订阅内容', hint: 'YAML、JSON、Base64 或节点链接'),
                ]);
                final settings = card(context, [
                  Text('转换设置', style: theme.textTheme.titleLarge),
                  const SizedBox(height: 14),
                  DropdownMenu<String>(
                    label: const Text('节点证书校验'),
                    expandedInsets: EdgeInsets.zero,
                    requestFocusOnTap: false,
                    enabled: !busy,
                    initialSelection: tls,
                    onSelected: (value) {
                      if (value != null) setState(() => tls = value);
                    },
                    dropdownMenuEntries: const [
                      DropdownMenuEntry(value: 'insecure', label: '关闭（兼容模式）'),
                      DropdownMenuEntry(value: 'preserve', label: '遵循原订阅'),
                      DropdownMenuEntry(value: 'verify', label: '开启（严格模式）'),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Text(
                    tls == 'insecure'
                        ? '仅对信任的节点使用兼容模式。'
                        : '读取订阅链接时始终使用浏览器的 HTTPS 验证。',
                    style: muted,
                  ),
                  TextButton(
                    onPressed: busy
                        ? null
                        : () => setState(() => manualOpen = !manualOpen),
                    child: Text(manualOpen ? '收起手动节点' : '添加手动节点'),
                  ),
                  if (manualOpen)
                    field(manual, '手动节点', hint: '粘贴节点链接或 Mihomo 节点文档'),
                  const SizedBox(height: 14),
                  FilledButton(
                    onPressed: busy ? null : generate,
                    style: actionStyle,
                    child: const Text('生成两份配置'),
                  ),
                  if (busy)
                    TextButton(
                      onPressed: () => cancel(),
                      child: const Text('取消生成'),
                    ),
                ]);
                return ListView(
                  padding: EdgeInsets.fromLTRB(
                    wide ? 30 : 16,
                    wide ? 36 : 18,
                    wide ? 30 : 16,
                    32,
                  ),
                  children: [
                    Container(
                      padding: EdgeInsets.all(wide ? 34 : 22),
                      decoration: BoxDecoration(
                        color: colors.primaryContainer,
                        borderRadius: BorderRadius.circular(24),
                        border: Border.all(
                          color: colors.primary.withValues(alpha: .24),
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Container(
                            width: 38,
                            height: 5,
                            decoration: BoxDecoration(
                              color: seed,
                              borderRadius: BorderRadius.circular(3),
                            ),
                          ),
                          const SizedBox(height: 14),
                          Semantics(
                            header: true,
                            child: Text(
                              '订阅转换面板',
                              style:
                                  (wide
                                          ? theme.textTheme.headlineLarge
                                          : theme.textTheme.headlineMedium)
                                      ?.copyWith(
                                        color: colors.onPrimaryContainer,
                                        fontWeight: FontWeight.w800,
                                      ),
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '导入节点，用独立分流规则生成 Mihomo 与 sing-box 配置。',
                            style: theme.textTheme.bodyLarge?.copyWith(
                              color: colors.onPrimaryContainer,
                              height: 1.55,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 16),
                    if (wide)
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Expanded(flex: 6, child: import),
                          const SizedBox(width: 16),
                          Expanded(flex: 5, child: settings),
                        ],
                      )
                    else ...[
                      import,
                      const SizedBox(height: 12),
                      settings,
                    ],
                    if (notice case final message?) ...[
                      const SizedBox(height: 14),
                      if (busy) const LinearProgressIndicator(),
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 10),
                        child: Semantics(
                          liveRegion: true,
                          child: Text(
                            message,
                            style: muted?.copyWith(
                              color: failed
                                  ? colors.error
                                  : colors.onSurfaceVariant,
                            ),
                          ),
                        ),
                      ),
                    ],
                    if (result case final output?) ...[
                      const SizedBox(height: 16),
                      KeyedSubtree(
                        key: resultsKey,
                        child: card(context, [
                          Semantics(
                            header: true,
                            child: Text(
                              '配置已生成',
                              style: theme.textTheme.titleLarge,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '${output.nodes} 个节点 · ${output.rules} 条分流规则',
                            style: muted,
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '主代理组「${output.mainGroup}」 · 自动组「${output.autoGroup}」',
                            style: muted,
                          ),
                          if ((output.skippedPlaceholders ?? 0) > 0) ...[
                            const SizedBox(height: 10),
                            Text(
                              '已跳过 ${output.skippedPlaceholders} 个指向本机的订阅占位节点。',
                              style: muted,
                            ),
                          ],
                          if (output.hasNodeProviders == true) ...[
                            const SizedBox(height: 10),
                            Text(
                              '配置引用了单独的节点提供器。如需加入其中的节点，请从客户端导出后一起导入。',
                              style: muted,
                            ),
                          ],
                          if (output.missingGroups?.toDart case final groups?
                              when groups.isNotEmpty) ...[
                            const SizedBox(height: 10),
                            Text(
                              '已省略没有合适节点的测速组：${groups.map((group) => group.toDart).join('、')}。'
                              '对应手选组默认拒绝连接，可在客户端手动选择「${output.mainGroup}」跟随主代理。',
                              style: muted,
                            ),
                          ],
                          const SizedBox(height: 14),
                          FilledButton.tonal(
                            onPressed: () => download(
                              'mihomo.yaml'.toJS,
                              output.mihomo!.toJS,
                            ),
                            style: actionStyle,
                            child: const Text('下载 Mihomo YAML'),
                          ),
                          const SizedBox(height: 8),
                          FilledButton.tonal(
                            onPressed: () => download(
                              'sing-box.json'.toJS,
                              output.singbox!.toJS,
                            ),
                            style: actionStyle,
                            child: const Text('下载 sing-box JSON'),
                          ),
                          TextButton(
                            onPressed: () => setState(() => result = null),
                            child: const Text('清除结果'),
                          ),
                        ]),
                      ),
                    ],
                    const SizedBox(height: 18),
                    Text('配置在浏览器内生成。订阅与节点只在当前页面处理，下载的文件请妥善保管。', style: muted),
                  ],
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}
