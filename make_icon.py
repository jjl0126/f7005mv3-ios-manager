import zlib, struct, math, os, sys
def write_png(path, size, pixels):
    raw = b''.join(b'\x00' + pixels[y*size*3:(y+1)*size*3] for y in range(size))
    def chunk(t, data):
        c = struct.pack('>I', len(data)) + t + data
        return c + struct.pack('>I', zlib.crc32(t + data) & 0xffffffff)
    png = b'\x89PNG\r\n\x1a\n'
    png += chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 2, 0, 0, 0))
    png += chunk(b'IDAT', zlib.compress(raw, 6))
    png += chunk(b'IEND', b'')
    open(path, 'wb').write(png)
def render(size):
    px = bytearray(size*size*3)
    def put(x, y, rgb):
        if 0 <= x < size and 0 <= y < size:
            i = (y*size+x)*3; px[i:i+3] = bytes(rgb)
    for y in range(size):
        for x in range(size):
            t = (x+y)/(2*size)
            d = math.hypot(x/size-0.5, y/size-0.42)
            glow = max(0.0, 1-d*1.9)
            base = (int(4+18*t+30*glow), int(8+55*t+95*glow), int(26+110*t+120*glow))
            put(x, y, base)
    s = size/1024.0
    def disc(cx, cy, r, rgb):
        for y in range(int((cy-r)*s), int((cy+r)*s)+1):
            for x in range(int((cx-r)*s), int((cx+r)*s)+1):
                if (x/s-cx)**2 + (y/s-cy)**2 <= r*r: put(x, y, rgb)
    def arc(cx, cy, r, w, rgb):
        for y in range(int((cy-r-w)*s), int((cy)*s)+1):
            for x in range(int((cx-r-w)*s), int((cx+r+w)*s)+1):
                dx, dy = x/s-cx, y/s-cy
                dist = math.hypot(dx, dy)
                ang = math.degrees(math.atan2(-dy, dx))
                if abs(dist-r) <= w/2 and 25 <= ang <= 155: put(x, y, rgb)
    def line(x1,y1,x2,y2,w,rgb):
        steps = int(max(abs(x2-x1), abs(y2-y1))*s)+1
        for i in range(steps+1):
            disc(x1+(x2-x1)*i/steps, y1+(y2-y1)*i/steps, w/2, rgb)
    cyan=(90,225,255); light=(170,245,255)
    for (x,y) in [(205,300),(819,300),(512,150)]:
        line(x,y,512,560,5,(40,90,140))
    for r,c in [(150,(120,255,220)),(245,(80,225,255)),(340,(70,150,255))]:
        arc(512,560,r,52,(20,80,150)); arc(512,560,r,34,c)
    for (x,y) in [(205,300),(819,300),(512,150)]: disc(x,y,26,light)
    disc(512,560,52,(255,255,255)); disc(512,560,30,(0,170,255))
    # router body
    for y in range(int(700*s), int(820*s)):
        for x in range(int(232*s), int(792*s)):
            put(x,y,(24,42,86))
    for i,x in enumerate([330,450,570,690]):
        disc(x,760,22,(70,255,170) if i<3 else (255,190,70))
    return px
out = sys.argv[1] if len(sys.argv)>1 else '.'
os.makedirs(out, exist_ok=True)
for name,size in [('AppIcon60x60@2x.png',120),('AppIcon60x60@3x.png',180),
                  ('AppIcon76x76@2x.png',152),('AppIcon83.5x83.5@2x.png',167),
                  ('icon-1024.png',1024)]:
    write_png(os.path.join(out,name), size, render(size))
print('icons done')
