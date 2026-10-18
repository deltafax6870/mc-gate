package net.mcgate.client;

import java.nio.file.Path;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/** Tests Java TLS, transcript validation, Ed25519 and the real Minecraft status path. */
public final class ProtocolProbe {
    private static void vi(OutputStream out,int n)throws Exception{do{int b=n&127;n>>>=7;out.write(b|(n!=0?128:0));}while(n!=0);}
    private static int vi(InputStream in)throws Exception{int n=0;for(int s=0;s<35;s+=7){int b=in.read();if(b<0)throw new EOFException();n|=(b&127)<<s;if(b<128)return n;}throw new IOException("bad VarInt");}
    public static void main(String[] args)throws Exception{
        Session session=new Session(Path.of(args[0]));try(Socket s=session.open()){
            s.setSoTimeout(5000);ByteArrayOutputStream packet=new ByteArrayOutputStream();packet.write(0);vi(packet,775);byte[] host=session.config().protected_host().getBytes(StandardCharsets.UTF_8);vi(packet,host.length);packet.write(host);new DataOutputStream(packet).writeShort(session.config().protected_port());packet.write(1);
            OutputStream out=s.getOutputStream();vi(out,packet.size());out.write(packet.toByteArray());out.write(new byte[]{1,0});out.flush();InputStream in=s.getInputStream();int size=vi(in);if(size>1048576||vi(in)!=0)throw new IOException("invalid status");int n=vi(in);if(n<0||n>1048576)throw new IOException("large status");System.out.println(new String(in.readNBytes(n),StandardCharsets.UTF_8));
        }
        if(args.length>1)Thread.sleep(Long.parseLong(args[1])*1000L);
    }
}
