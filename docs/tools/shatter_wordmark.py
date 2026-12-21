#!/usr/bin/env python3
"""Breaks the VC-K wordmark into shards, for the "page not found" pages.

Every shard shows the whole wordmark through its own clip path, moved and turned away from the point of impact. The
shards are the same on every run (fixed seed).

Usage: python3 -I docs/tools/shatter_wordmark.py docs/docs/assets/images/wordmark.svg \
           docs/overrides/partials/wordmark-shattered.svg
The pages include the result inline, where its animation starts with every page load; as an image, a cached copy would
stay broken. Copy it into docs/gh-pages-root/404.html as well, which has to work without the files of a version.
"""
import re, math, random, sys
src=open(sys.argv[1]).read()
inner=re.search(r'(<g\s+inkscape:label="Layer 1".*</g>)\s*</svg>',src,re.S).group(1)
inner=re.sub(r'\s+(inkscape|sodipodi):[\w-]+="[^"]*"','',inner)
inner=re.sub(r'font-size:[^;"]*;|font-family:[^;"]*;|-inkscape-font-specification:[^;"]*;|text-align:[^;"]*;|text-anchor:[^;"]*;|stroke-width:[^;"]*;?','',inner)
inner=re.sub(r'\s*\n\s*',' ',inner)
W,H=44.463509,9.2464228
x0,y0,x1,y1=-1.0,-1.0,W+1.0,H+1.0
rnd=random.Random(404)
P=(15.2,5.6)  # the point of impact
def hit(a):
    dx,dy=math.cos(a),math.sin(a); ts=[]
    if dx>0: ts.append((x1-P[0])/dx)
    if dx<0: ts.append((x0-P[0])/dx)
    if dy>0: ts.append((y1-P[1])/dy)
    if dy<0: ts.append((y0-P[1])/dy)
    t=min(ts); return (P[0]+t*dx,P[1]+t*dy)
n=13
angles=[(i+rnd.uniform(-.28,.28))*2*math.pi/n for i in range(n)]
pts=[hit(a) for a in angles]+[(x0,y0),(x1,y0),(x1,y1),(x0,y1)]
pts.sort(key=lambda p: math.atan2(p[1]-P[1],p[0]-P[0]))
def lerp(a,b,t): return (a[0]+(b[0]-a[0])*t,a[1]+(b[1]-a[1])*t)
fr=[rnd.uniform(.3,.55) for _ in pts]
shards=[]
for i in range(len(pts)):
    a,b=pts[i],pts[(i+1)%len(pts)]; fa,fb=fr[i],fr[(i+1)%len(pts)]
    ma,mb=lerp(P,a,fa),lerp(P,b,fb)
    shards.append([P,ma,mb])
    far=max(math.dist(P,a),math.dist(P,b))
    if far>16:  # long shards break once more
        ga,gb=lerp(P,a,fa+(1-fa)*rnd.uniform(.4,.6)),lerp(P,b,fb+(1-fb)*rnd.uniform(.4,.6))
        shards.append([ma,ga,gb,mb]); shards.append([ga,a,b,gb])
    else: shards.append([ma,a,b,mb])
out=[]; clips=[]
for k,poly in enumerate(shards):
    cx=sum(p[0] for p in poly)/len(poly); cy=sum(p[1] for p in poly)/len(poly)
    d=math.dist(P,(cx,cy)); ux,uy=((cx-P[0])/d,(cy-P[1])/d) if d else (0,0)
    m=0.22+0.05*d+rnd.uniform(0,.25)
    tx=ux*m+rnd.uniform(-.12,.12); ty=uy*m*0.8+0.012*d*d**0.5+rnd.uniform(-.1,.1)
    rot=rnd.uniform(2,6)*rnd.choice((-1,1))*(1 if d>3 else .5)
    clips.append(f'<clipPath id="s{k}"><polygon points="{" ".join(f"{x:.2f},{y:.2f}" for x,y in poly)}"/></clipPath>')
    out.append(f'<g class="s" clip-path="url(#s{k})" transform="translate({tx:.2f} {ty:.2f}) rotate({rot:.1f} {cx:.2f} {cy:.2f})"><use href="#w"/></g>')
vb=(-4.5,-3.5,W+9,H+9.5)
svg=f'''<!-- The VC-K wordmark (wordmark.svg), broken into shards for the "page not found" pages. Generated: every shard shows
     the whole wordmark through its own clip path, moved and turned away from the point of impact. -->
<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb[0]} {vb[1]} {vb[2]:.2f} {vb[3]:.2f}" role="img" aria-label="The VC-K wordmark, shattered">
<style>
.s{{animation:shatter .6s cubic-bezier(.15,.85,.3,1) .4s backwards}}
@keyframes shatter{{from{{transform:none}}}}
@media (prefers-reduced-motion:reduce){{.s{{animation:none}}}}
</style>
<defs>
<g id="w">{inner}</g>
{chr(10).join(clips)}
</defs>
{chr(10).join(out)}
</svg>
'''
open(sys.argv[2],'w').write(svg); print(len(shards),'shards',len(svg),'bytes')
