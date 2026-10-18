package net.mcgate.client;

import com.google.gson.*;
import io.netty.buffer.*;
import io.netty.channel.*;
import io.netty.util.ReferenceCountUtil;
import io.netty.handler.ssl.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** Runs before Minecraft's frame codec. No loopback listener or shared token. */
public final class GateHandler extends ChannelDuplexHandler {
    private final Session session; private final String contract;
    private JsonObject request; private int state; private boolean done;
    private ByteBuf input; private ScheduledFuture<?> timer;
    private final List<Pending> pending=new ArrayList<>(); private int pendingBytes;
    private record Pending(Object message,ChannelPromise promise){}
    public GateHandler(Session s,String c){session=s;contract=c;}
    @Override public void channelActive(ChannelHandlerContext ctx)throws Exception{
        timer=ctx.executor().schedule(()->fail(ctx,new IOException("gateway handshake deadline")),5,TimeUnit.SECONDS);
        input=ctx.alloc().buffer(256);request=session.request("game.challenge");request.addProperty("contract_id",contract);
    }
    @Override public void userEventTriggered(ChannelHandlerContext ctx,Object event)throws Exception{if(event instanceof SslHandshakeCompletionEvent result){try{if(!result.isSuccess())throw new IOException("gateway TLS handshake failed");session.verifyGateway(ctx.pipeline().get(SslHandler.class).engine().getSession());send(ctx,request);}catch(Exception e){fail(ctx,e);}}else ctx.fireUserEventTriggered(event);}
    private void send(ChannelHandlerContext ctx,JsonObject r){byte[] b=Session.JSON.toJson(r).getBytes(StandardCharsets.UTF_8);ctx.writeAndFlush(ctx.alloc().buffer(4+b.length).writeInt(b.length).writeBytes(b));}
    @Override public void channelRead(ChannelHandlerContext ctx,Object msg)throws Exception{
        if(done){ctx.fireChannelRead(msg);return;}
        if(!(msg instanceof ByteBuf b)){ReferenceCountUtil.release(msg);fail(ctx,new IOException("unexpected gateway input"));return;}
        try{
            if(input.readableBytes()+b.readableBytes()>16392)throw new IOException("gateway input bound exceeded");input.writeBytes(b);
            while(!done&&input.readableBytes()>=4){input.markReaderIndex();int n=input.readInt();if(n<1||n>8192)throw new IOException("invalid gateway frame");if(input.readableBytes()<n){input.resetReaderIndex();break;}
                String text=input.readCharSequence(n,StandardCharsets.UTF_8).toString();JsonObject r=JsonParser.parseString(text).getAsJsonObject();
                if(!Session.approved(r))throw new IOException("gateway authorization denied");
                if(state==0){String sig=session.sign(r,request,"game.prove");request.addProperty("operation","game.prove");request.addProperty("request_id",Session.token());request.addProperty("challenge_id",r.get("challenge_id").getAsString());request.addProperty("signature",sig);state=1;send(ctx,request);}
                else{done=true;if(timer!=null)timer.cancel(false);for(Pending p:pending)ctx.write(p.message,p.promise);pending.clear();ctx.flush();ctx.fireChannelActive();if(input.isReadable())ctx.fireChannelRead(input.readRetainedSlice(input.readableBytes()));ctx.pipeline().remove(this);}
            }
            if(!done)input.discardReadBytes();
        }catch(Exception e){fail(ctx,e);}finally{b.release();}
    }
    @Override public void write(ChannelHandlerContext ctx,Object msg,ChannelPromise promise){
        if(done){ctx.write(msg,promise);return;}int size=msg instanceof ByteBuf b?b.readableBytes():8193;
        if(pending.size()>=32||(pendingBytes+=size)>65536){ReferenceCountUtil.release(msg);promise.tryFailure(new IOException("pre-auth output limit"));fail(ctx,new IOException("pre-auth output limit"));return;}pending.add(new Pending(msg,promise));
    }
    private void fail(ChannelHandlerContext ctx,Throwable e){session.invalidate();for(Pending p:pending){ReferenceCountUtil.release(p.message);p.promise.tryFailure(e);}pending.clear();if(timer!=null)timer.cancel(false);System.getLogger("mcgate").log(System.Logger.Level.WARNING,"protected connection rejected: "+e.getMessage());ctx.close();}
    @Override public void channelInactive(ChannelHandlerContext ctx){if(!done)fail(ctx,new IOException("gateway disconnected"));ctx.fireChannelInactive();}
    @Override public void exceptionCaught(ChannelHandlerContext ctx,Throwable cause){fail(ctx,cause);}
    @Override public void handlerRemoved(ChannelHandlerContext ctx){if(input!=null){input.release();input=null;}}
}
