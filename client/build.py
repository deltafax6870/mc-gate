#!/usr/bin/env python3
"""Build unobfuscated Minecraft 26.1.2 adapters using official game/loader inputs.

Requires Python 3 and JDK 25+ (JAVA_HOME or PATH). No game or dependency classes
are bundled. Download checksums and all input hashes are recorded in build/.
"""
import hashlib, json, os, pathlib, shutil, subprocess, urllib.request, zipfile
ROOT = pathlib.Path(__file__).resolve().parent
DEPS = ROOT.parent / '.local' / 'client-deps'
BUILD = ROOT / 'build'
DEPS.mkdir(parents=True, exist_ok=True); BUILD.mkdir(exist_ok=True)
inputs=[]
def fetch(url, name, expected=None, algorithm='sha1'):
    p=DEPS/name
    if not p.exists():
        with urllib.request.urlopen(url, timeout=90) as r: data=r.read()
        p.write_bytes(data)
    data=p.read_bytes()
    if expected and hashlib.new(algorithm,data).hexdigest()!=expected: raise RuntimeError('checksum mismatch: '+name)
    inputs.append(dict(name=name,url=url,sha256=hashlib.sha256(data).hexdigest()))
    return p
def getjson(url):
    with urllib.request.urlopen(url,timeout=30) as r:return json.load(r)
manifest=getjson('https://piston-meta.mojang.com/mc/game/version_manifest_v2.json')
version=next(x for x in manifest['versions'] if x['id']=='26.1.2')
mc=getjson(version['url']); d=mc['downloads']['client']
cp=[fetch(d['url'],'minecraft-26.1.2.jar',d['sha1'])]
for lib in mc['libraries']:
    artifact=lib.get('downloads',{}).get('artifact')
    if artifact and (lib['name'].startswith(('io.netty:','com.google.code.gson:','org.slf4j:','com.google.guava:'))):
        cp.append(fetch(artifact['url'],pathlib.Path(artifact['path']).name,artifact['sha1']))
for url,name in [
 ('https://maven.fabricmc.net/net/fabricmc/fabric-loader/0.20.0/fabric-loader-0.20.0.jar','fabric-loader.jar'),
 ('https://maven.fabricmc.net/net/fabricmc/sponge-mixin/0.17.3+mixin.0.8.7/sponge-mixin-0.17.3+mixin.0.8.7.jar','mixin.jar'),
 ('https://maven.neoforged.net/releases/net/neoforged/fancymodloader/loader/11.0.15/loader-11.0.15.jar','fml-loader.jar'),
 ('https://maven.neoforged.net/releases/net/neoforged/mergetool/2.0.7/mergetool-2.0.7-api.jar','mergetool-api.jar')]:
    cp.append(fetch(url,name))
jhome=os.environ.get('JAVA_HOME')
javac=str(pathlib.Path(jhome)/'bin/javac') if jhome else 'javac'
shared=list((ROOT/'src/main/java').rglob('*.java'))
mixins={'required':True,'package':'net.mcgate.mixin','compatibilityLevel':'JAVA_25','client':['ResolverMixin','ConnectionMixin'],'injectors':{'defaultRequire':1}}
for loader in ['fabric','neoforge']:
    dest=BUILD/loader
    if dest.exists(): shutil.rmtree(dest)
    dest.mkdir()
    sources=shared+list((ROOT/f'src/{loader}/java').rglob('*.java'))
    subprocess.run([javac,'--release','25','-proc:none','-cp',os.pathsep.join(map(str,cp)),'-d',str(dest),*map(str,sources)],check=True)
    (dest/'mcgate.mixins.json').write_text(json.dumps(mixins,indent=2))
    (dest/'LICENSE').write_text((ROOT.parent/'LICENSE').read_text())
    (dest/'THIRD_PARTY.md').write_text((ROOT.parent/'THIRD_PARTY.md').read_text())
    if loader=='fabric':
        meta={'schemaVersion':1,'id':'mcgate','version':'0.1.0','name':'MC Gate','environment':'client','license':'MIT','entrypoints':{'client':['net.mcgate.fabric.McGateFabric']},'mixins':['mcgate.mixins.json'],'depends':{'fabricloader':'>=0.20.0','minecraft':'26.1.2','java':'>=25'}}
        (dest/'fabric.mod.json').write_text(json.dumps(meta,indent=2))
    else:
        (dest/'META-INF').mkdir(exist_ok=True)
        (dest/'META-INF/neoforge.mods.toml').write_text('''modLoader="javafml"
loaderVersion="[11,)"
license="MIT"
[[mods]]
modId="mcgate"
version="0.1.0"
displayName="MC Gate"
description="Per-connection public-key proof for configured Minecraft gateways."
[[mixins]]
config="mcgate.mixins.json"
[[dependencies.mcgate]]
modId="minecraft"
type="required"
versionRange="[26.1.2]"
side="CLIENT"
''')
    jar=BUILD/f'mcgate-{loader}-26.1.2-0.1.0.jar'
    with zipfile.ZipFile(jar,'w',zipfile.ZIP_DEFLATED) as z:
        for file in sorted(dest.rglob('*')):
            if file.is_file():
                info=zipfile.ZipInfo(str(file.relative_to(dest)),date_time=(2026,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,file.read_bytes())
    print(jar.name,hashlib.sha256(jar.read_bytes()).hexdigest())
(BUILD/'inputs.json').write_text(json.dumps(inputs,indent=2)+'\n')
