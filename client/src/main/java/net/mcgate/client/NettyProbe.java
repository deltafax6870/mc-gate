package net.mcgate.client;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.*;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.ssl.SslHandler;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.*;

/** Exercises the exact TLS/proof handler used by both Minecraft mixin adapters. */
public final class NettyProbe {
    private static void vi(ByteBuf out,int n){do{int b=n&127;n>>>=7;out.writeByte(b|(n!=0?128:0));}while(n!=0);}
    private static int vi(ByteBuf in){int n=0;for(int s=0;s<35;s+=7){if(!in.isReadable())throw new IndexOutOfBoundsException();int b=in.readUnsignedByte();n|=(b&127)<<s;if(b<128)return n;}throw new IllegalArgumentException("VarInt too large");}
    public static void main(String[] args)throws Exception{
        Session session=new Session(Path.of(args[0]));String lease=session.contract();CompletableFuture<String> result=new CompletableFuture<>();EventLoopGroup group=new NioEventLoopGroup(1);
        Channel channel=null;
        try{
            channel=new Bootstrap().group(group).channel(NioSocketChannel.class).handler(new ChannelInitializer<Channel>(){
                protected void initChannel(Channel ch){ch.pipeline().addLast(new SslHandler(session.sslEngine()),new GateHandler(session,lease),new ChannelInboundHandlerAdapter(){
                    ByteBuf input=Unpooled.buffer();
                    public void channelActive(ChannelHandlerContext ctx){ByteBuf packet=Unpooled.buffer();packet.writeByte(0);vi(packet,775);byte[] host=session.config().protected_host().getBytes(StandardCharsets.UTF_8);vi(packet,host.length);packet.writeBytes(host);packet.writeShort(session.config().protected_port());packet.writeByte(1);ByteBuf out=ctx.alloc().buffer();vi(out,packet.readableBytes());out.writeBytes(packet);packet.release();out.writeByte(1).writeByte(0);ctx.writeAndFlush(out);}
                    public void channelRead(ChannelHandlerContext ctx,Object msg){ByteBuf b=(ByteBuf)msg;try{input.writeBytes(b);input.markReaderIndex();int len;try{len=vi(input);}catch(IndexOutOfBoundsException e){input.resetReaderIndex();return;}if(len>1048576)throw new IllegalStateException("large status");if(input.readableBytes()<len){input.resetReaderIndex();return;}if(vi(input)!=0)throw new IllegalStateException("bad status");int size=vi(input);if(size>1048576)throw new IllegalStateException("large JSON");result.complete(input.readCharSequence(size,StandardCharsets.UTF_8).toString());}catch(Exception e){result.completeExceptionally(e);}finally{b.release();}}
                    public void exceptionCaught(ChannelHandlerContext ctx,Throwable e){result.completeExceptionally(e);ctx.close();}
                    public void channelInactive(ChannelHandlerContext ctx){if(!result.isDone())result.completeExceptionally(new IllegalStateException("proof path closed"));input.release();}
                });}
            }).connect(session.endpoint()).sync().channel();
            System.out.println(result.get(10,TimeUnit.SECONDS));
        }finally{if(channel!=null)channel.close().sync();group.shutdownGracefully().sync();}
    }
}
