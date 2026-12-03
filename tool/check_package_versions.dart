import 'dart:io';

const packageNames = <String>[
  'flutter_sangfor',
  'flutter_sangfor_atrust',
  'flutter_sangfor_easy_connect',
];

void main() {
  final root = File(Platform.script.toFilePath()).parent.parent;
  final versions = <String, String>{};
  for (final name in packageNames) {
    final file = File('${root.path}/packages/$name/pubspec.yaml');
    final match = RegExp(r'^version:\s*(\S+)', multiLine: true)
        .firstMatch(file.readAsStringSync());
    if (match == null) throw StateError('$name has no version');
    versions[name] = match.group(1)!;
  }
  final unique = versions.values.toSet();
  if (unique.length != 1) {
    throw StateError('package versions are not lockstep: $versions');
  }
  final tag = Platform.environment['GITHUB_REF_NAME'];
  if (tag != null && tag.startsWith('v') && tag.substring(1) != unique.single) {
    throw StateError('package version ${unique.single} does not match $tag');
  }
  stdout.writeln('lockstep package version ${unique.single}');
}
