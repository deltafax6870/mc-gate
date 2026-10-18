package net.mcgate.client;

import java.net.*;
import java.nio.file.*;
import java.util.Optional;

public final class ClientBridge {
    private static Path directory;
    private static Session session;
    private static Session.Config target;
    public static synchronized void init(Path configDir) {
        directory=configDir.resolve("mcgate");
        try{Session.generateIdentity(directory);}catch(Exception e){System.getLogger("mcgate").log(System.Logger.Level.ERROR,"Cannot initialize device identity",e);}
        try{if(Files.exists(directory.resolve("server.json")))target=Session.JSON.fromJson(Files.readString(directory.resolve("server.json")),Session.Config.class);}
        catch(Exception e){System.getLogger("mcgate").log(System.Logger.Level.ERROR,"Invalid protected-server configuration",e);}
    }
    public static synchronized boolean matches(String host,int port){if(directory==null)init(Path.of("config"));return target!=null&&target.protected_host().equalsIgnoreCase(host)&&target.protected_port()==port;}
    private static synchronized Session session() throws Exception {
        if(directory==null)init(Path.of("config"));
        if(session==null&&Files.exists(directory.resolve("server.json")))session=new Session(directory);
        return session;
    }
    public static Optional<GateAddress> resolve(String host,int port)throws Exception {
        Session s=session();if(s==null||!s.config().protected_host().equalsIgnoreCase(host)||s.config().protected_port()!=port)return Optional.empty();
        String contract=s.contract();InetSocketAddress target=s.endpoint();if(target.isUnresolved())throw new UnknownHostException("gateway hostname");
        return Optional.of(new GateAddress(target,s,contract));
    }
    public static final class GateAddress extends InetSocketAddress {
        public final Session session; public final String contract;
        GateAddress(InetSocketAddress a,Session s,String c){super(a.getAddress(),a.getPort());session=s;contract=c;}
    }
}
