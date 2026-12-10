#ifndef __rai__raims__user_db_h__
#define __rai__raims__user_db_h__

#include <raims/transport.h>
#include <raims/user.h>
#include <raims/msg.h>
#include <raims/sub_list.h>
#include <raims/sub.h>
#include <raims/sub_const.h>
#include <raims/peer.h>
#include <raims/state_test.h>
#include <raims/event_rec.h>
#include <raims/debug.h>

namespace rai {
namespace ms {

static const uint64_t PING_DEFAULT_TIMEOUT_NS = 5000000000ULL; /* 5 secs */
static const uint32_t PING_DEFAULT_FAIL_COUNT = 3, /* misses before a ping timeout */
                      PING_DEFAULT_DROP_COUNT = 6, /* misses before a peer is dropped */
                      PING_DEFAULT_BACKOFF    = 3, /* timeout doublings on consecutive misses */
                      MAX_PING_COUNT          = 64,
                      MAX_PING_BACKOFF        = 16; /* timeout doublings allowed */
static const uint32_t MAX_ORPHAN_BACKOFF      = 12; /* dwell doublings allowed */
static const uint64_t MAX_ORPHAN_SECS         = 3600; /* cap for grace and dwell */
static const uint32_t MAX_PEER_ADD_RETRIES    = 255; /* peer add attempts after the first */
static const uint64_t MAX_PEER_ADD_SECS       = 60, /* cap for peer_add_timeout */
                        MAX_ANNOUNCE_SECS     = 3600; /* cap for adjacency_announce */
static const uint32_t HB_DEFAULT_INTERVAL = 10, /* seconds */
                      DEFAULT_RELIABILITY = 15; /* seconds */
/* random ms mod for pending peer add request (65ms) */
static const uint64_t PEER_RAND_DELAY_NS  = 64 * 1024 * 1024;

/* construct a subject for inbox */
struct ShortSubjectBuf : public MsgBuf {
  /* should be at least pre[40].nonce[22].suf[40] */
  char buf[ 128 ];
  ShortSubjectBuf() : MsgBuf( this->buf ) {}
  ShortSubjectBuf( const char *pre,  const UserNonce &un )
    : MsgBuf( this->buf ) {
    this->s( pre ).s( "." ).n( un.nonce );
  }
};
/* construct an inbox */
struct InboxBuf : public ShortSubjectBuf {
  /* make _I.Nonce. */
  InboxBuf( const UserNonce &un,  const char *x = NULL )
      : ShortSubjectBuf( _INBOX, un ) {
    this->s( "." ); if ( x != NULL ) this->s( x );
  }
  InboxBuf( const UserNonce &un,  uint32_t reply )
      : ShortSubjectBuf( _INBOX, un ) {
    this->s( "." ).i( reply );
  }
};
/* construct an mcast */
struct McastBuf : public ShortSubjectBuf {
  /* make _M. */
  McastBuf() { this->s( "_M." ); }
};

enum UserNonceState {
  CHALLENGE_STATE         =       1, /* challenge sent, this is timed for retry */
  AUTHENTICATED_STATE     =       2, /* challenge recvd and auth succeeded */
  INBOX_ROUTE_STATE       =       4, /* inbox routed to source */
  IN_ROUTE_LIST_STATE     =       8, /* is a member of the route list */
  SENT_ZADD_STATE         =    0x10, /* sent a zadd to peers after auth */
  IN_HB_QUEUE_STATE       =    0x20, /* is a member of the heartbeat queue */
  SUBS_REQUEST_STATE      =    0x40, /* is a member of the subs queue */
  ADJACENCY_REQUEST_STATE =    0x80, /* is a member of the adj queue */
  PING_STATE              =   0x100, /* is a member of the ping queue */
  ZOMBIE_STATE            =   0x200, /* timed out, no clear dead signal */
  DEAD_STATE              =   0x400, /* dead from bye or z.del */
  UCAST_URL_STATE         =   0x800, /* has ucast url */
  UCAST_URL_SRC_STATE     =  0x1000, /* routes through a ucast url */
  MESH_URL_STATE          =  0x2000, /* has a mesh url */
  HAS_HB_STATE            =  0x4000, /* recvd a hb */
  IS_INIT_STATE           =  0x8000, /* if initialized with reset() */
  IS_VALID_STATE          = 0x10000,
  DIRECT_LINK_STATE       = 0x20000,
  MESH_REQUEST_STATE      = 0x40000,
  WAS_REACHABLE_STATE     = 0x80000, /* a completed adjacency walk reached this peer */
};
static const size_t MAX_NONCE_STATE_STRING = 16 * 16; /* 16 states * 16 chars*/
char *user_state_string( uint32_t state,  char *buf ) noexcept;
char *user_state_abrev( uint32_t state, char *buf ) noexcept;

template <class T>
struct UserStateTest : public StateTest<T> {
  char *state_to_string( char *buf ) {
    return user_state_string( ((T *) this)->state, buf );
  }
};

struct ThrottleState {
  uint64_t       mono_time;
  uint32_t     & state;
  uint32_t       req_count;
  const uint32_t state_bit;
  ThrottleState( uint32_t &stat,  UserNonceState bit )
    : mono_time( 0 ), state( stat ), req_count( 0 ), state_bit( bit ) {}
};

struct UserBridge;
struct UserDB;
struct NameSvc;
union  NameInbox;
struct UserRoute : public UserStateTest<UserRoute> {
  static const  int32_t NO_RTE  = -1;
  static const uint32_t NO_HOPS = -1;
  UserBridge      & n;          /* owner of route */
  TransportRoute  & rte;        /* transport of route */
  kv::PeerId        mcast,      /* fd src, tcp fd or pgm fd */
                    inbox;      /* inbox, may be the same as mcast */
  uint32_t          state,      /* whether in route list */
                    url_hash,   /* hash of ucast_url, mesh_url */
                    list_id;    /* the user route list ptr */
  uint64_t          bytes_sent, /* bytes sent ptp */
                    msgs_sent;  /* msgs sent ptp */
  StringVal         ucast_url,  /* if multicast pgm, ucast has url */
                    mesh_url;   /* if mesh conn, mesh has url */
  const UserRoute * ucast_src;  /* route through url on another route */
  UserRoute       * next,       /* link in route list */
                  * back;
  void * operator new( size_t, void *ptr ) { return ptr; }
  UserRoute( UserBridge &u,  TransportRoute &r )
    : n( u ), rte( r ), next( 0 ), back( 0 ) {
    this->reset();
  }
  bool is_init( void ) const {
    return this->is_set( IS_INIT_STATE ) != 0;
  }
  bool is_valid( void ) const {
    return this->is_init() &&
           this->is_set( IS_VALID_STATE ) != 0;
  }
  void invalidate( void ) {
    this->state      = IS_INIT_STATE;
    this->ucast_url.zero();
    this->mesh_url.zero();
    this->url_hash   = 0;
    this->bytes_sent = 0;
    this->msgs_sent  = 0;
    this->ucast_src  = NULL;
  }
  void connected( uint32_t hops ) {
    this->set( IS_VALID_STATE );
    if ( hops == 0 )
      this->set( DIRECT_LINK_STATE );
    else
      this->clear( DIRECT_LINK_STATE );
  }
  uint32_t hops( void ) const {
    if ( ! this->is_set( IS_VALID_STATE ) )
      return NO_HOPS;
    return this->is_set( DIRECT_LINK_STATE ) ? 0 : 1;
  }
  void reset( void ) {
    this->mcast.fd = NO_RTE;
    this->inbox.fd = NO_RTE;
    this->list_id  = NO_RTE;
    this->invalidate();
  }
  bool set_ucast( UserDB &user_db,  const void *p,  size_t len,
                  const UserRoute *src ) noexcept;
  bool set_mesh( UserDB &user_db,  const void *p,  size_t len ) noexcept;

  char * inbox_route_str( char *buf,  size_t buflen ) noexcept;
};

struct InboxRecvSeqno {
  kv::ArrayCount<uint64_t, 4> seqno,
                              zpath_seqno;
  void init( void ) {
    this->seqno.clear();
    this->zpath_seqno.clear();
  }
  uint64_t & next_path_recv( uint8_t path_select,  PublishType pub_type ) {
    return ( path_select != 0 ? this->seqno[ path_select ] :
           this->zpath_seqno[ pub_type ] );
  }
  void set_next_recv( uint8_t path_select,  uint64_t seqno,
                      PublishType pub_type ) {
    this->next_path_recv( path_select, pub_type ) = seqno;
  }
  uint64_t max_path_recv( uint8_t path_select,  uint64_t seqno,
                          PublishType pub_type ) {
    uint64_t & ref = this->next_path_recv( path_select, pub_type );
    if ( seqno > ref )
      ref = seqno;
    return ref;
  }
  void add_path_recv( uint8_t path_select,  uint64_t cnt,
                      PublishType pub_type ) {
    uint64_t & ref = this->next_path_recv( path_select, pub_type );
    ref += cnt;
  }
};

struct InboxSendSeqno {
  kv::ArrayCount<uint64_t, 4> seqno,
                              zpath_seqno;
  uint32_t * send_counter;
  void init( uint32_t *ctr ) {
    this->seqno.clear();
    this->zpath_seqno.clear();
    this->send_counter = ctr;
  }
  uint64_t next_send( PublishType pub_type ) {
    uint64_t seqno = ++this->zpath_seqno[ pub_type ];
    this->send_counter[ pub_type ]++;
    return seqno;
  }
  uint64_t next_path_send( uint8_t path_select, PublishType pub_type ) {
    uint64_t seqno;
    if ( path_select != 0 )
      seqno = ++this->seqno[ path_select ];
    else
      seqno = ++this->zpath_seqno[ pub_type ];
    this->send_counter[ pub_type ]++;
    return seqno;
  }
};
typedef kv::ArrayCount<uint64_t, 4> GlobSeqno;

struct Rtt {
  uint64_t latency,
           mono_time;
};
struct RttHistory : public kv::ArrayCount< Rtt, 32 > {
  void append( Rtt &x ) {
    this->push( x );
    if ( x.mono_time - this->ptr[ 0 ].mono_time > sec_to_ns( 60 * 60 ) &&
         this->count > 32 ) {
      size_t amt = this->count / 4;
      ::memmove( this->ptr, &this->ptr[ this->count - amt ],
                 amt * sizeof( this->ptr[ 0 ] ) );
      this->count -= amt;
    }
  }
};

/* peer sessions */
struct UserBridge : public UserStateTest<UserBridge> {
  HashDigest         peer_key,            /* peer session key */
                     peer_hello;
  PeerEntry        & peer;                /* configuration entry */
  UserNonce          bridge_id;           /* the user hmac and nonce */
  ForwardCacheArray  forward_path; /* which tports to fwd */
  BloomRouteArray    bloom_rt;
  kv::BloomRoute   * bloom_uid;
  kv::BloomRef       bloom;               /* the subs by this user */
  AdjacencyTab       adjacency;           /* what nonce routes are adjacent */
  Nonce              uid_csum,            /* current xor of adjacency */
                     hb_cnonce;           /* last cnonce used for hb */
  ec25519_key        hb_pubkey;           /* last pubkey used for hb */
  UserRoute        * user_route;          /* the routes for this user */
  uint32_t           state,               /* UserNonceState bits */
                     uid,                 /* unique id for route */
                     hb_interval,         /* interval of heartbeat */
                     primary_route,       /* route with min hops */
                     hb_skew_ref,         /* uid reference for hb skew */
                     skew_upd;            /* if skew updated */
  int64_t            hb_skew,             /* time diff from hb */
                     ping_skew,           /* time diff from ping recv */
                     pong_skew,           /* time diff w/rtt from pong recv */
                     clock_skew;          /* best clock skew estimate */
  uint64_t           hb_seqno,            /* users hb seqno */
                     hb_time,             /* users hb time */
                     hb_mono_time,        /* time hb recvd */
                     start_time,          /* start timestamp */
                     sub_seqno,           /* seqno used for start/stop sub */
                     link_state_seqno,    /* seqno used for link state db */
                     last_req_seqno;
  UserRoute        * u_buf[ 24 ];         /* indexes user_route */
  StageAuth          auth[ 2 ];           /* auth handshake state */
  uint32_t           ping_send_count,
                     ping_recv_count,
                     pong_recv_count,
                     ping_fail_count,     /* ping counters */
                     ping_sync_adj,
                     challenge_count,     /* count of challenges */
                     hb_miss,             /* count of hb missed */
                     unknown_adj_refs,    /* link refs are yet to be resolved */
                     auth_count,          /* number of times authenticated */
                     host_id,             /* hash of user + create */
                     sync_sum_diff,
                     sync_send_seqno,
                     sync_recv_seqno,
                     sync_sum_req,
                     sync_sum_req_adj,
                     sync_sum_res,
                     sync_sum_res_adj,
                     null_sync_res,
                     orphaned_count;
  AuthStage          last_auth_type;
  uint64_t           null_route_count,
                     null_route_time,
                     unknown_link_seqno,  /* edge of link_state_seqno */
                     peer_recv_seqno,     /* seqno used for add/del/blm peer */
                     mcast_recv_seqno,    /* recv side mcast seqno */
                     subs_mono_time,      /* time subs reqeust sent */
                     sub_recv_mono_time,  /* time subscription reqeust recv */
                     ping_mono_time,      /* time start in ping state */
                     ping_timeout_ns,     /* timeout armed for this ping */
                     round_trip_time,     /* ping/pong */
                     min_rtt,             /* ping pong min rt time */
                     ping_send_time,      /* track ping times */
                     ping_recv_time,
                     pong_recv_time,      /* ping times */
                     stats_seqno,         /* _N.PEER. stats */
                     msg_repeat_count,    /* count mcast sub out of sequence */
                     msg_repeat_time,
                     msg_not_subscr_count, /* count mcast sub not subscribed */
                     msg_not_subscr_time,
                     msg_loss_time,       /* multicast message loss */
                     msg_loss_count,      /* count mcast msg loss */
                     inbox_msg_loss_time,
                     inbox_msg_loss_count,/* inbox message loss */
                     name_recv_seqno,     /* name service seqno/times */
                     name_recv_time,
                     name_recv_mask,
                     last_idl_pub,        /* one loss if many clients subscr */
                     inbound_msg_loss,    /* count of msg loss from subs */
                     link_state_sum,
                     sub_seqno_sum,
                     start_mono_time,     /* uptime from hb */
                     auth_mono_time,      /* when auth happens */
                     challenge_mono_time, /* time challenge sent */
                     remove_auth_time,
                     remove_auth_mono,
                     orphaned_mono_time,
                     orphan_since_mono;  /* when the peer last lost its route */
  kv::UIntHashTab  * inbound_svc_loss,    /* service msg loss map */
                   * inbound_svc_restart; /* service msg restart map */
  InboxSendSeqno     inbox;               /* track inbox sent/recv */
  InboxRecvSeqno     inbox_recv,
                     inbox_miss;          /* miss counters */
  GlobSeqno          glob_recv_seqno;     /* seqno by path for mcast */
  RttHistory         rtt;
  ThrottleState      adj_req_throttle,
                     mesh_req_throttle;
  uint16_t           reply_prefix;

  void * operator new( size_t, void *ptr ) { return ptr; }

  UserBridge( PeerEntry &pentry,  kv::BloomDB &db,  uint32_t seed,
              uint32_t *ctr )
      : peer( pentry ), bloom( seed, pentry.user.val, db ),
        adj_req_throttle( this->state, ADJACENCY_REQUEST_STATE ),
        mesh_req_throttle( this->state, MESH_REQUEST_STATE ) {
    this->bloom_rt.count = 0;
    this->bloom_rt.ptr   = NULL;
    this->bloom_rt.size  = 0;
    this->bloom_uid      = NULL;
    this->peer_key.zero();
    this->peer_hello.zero();
    this->uid_csum.zero();
    this->hb_cnonce.zero();
    this->hb_pubkey.zero();
    this->inbox.init( ctr );
    this->inbox_recv.init();
    this->inbox_miss.init();
    ::memset( &this->user_route , 0,
              (char *) (void *) &this->inbox -
              (char *) (void *) &this->user_route );
    this->orphan_since_mono = 0;
    this->hb_interval = HB_DEFAULT_INTERVAL;
    this->reply_prefix = kv::MAX_RTE;
  }
  static const uint32_t USER_ROUTE_SHIFT = 4,
                        USER_ROUTE_BASE  = ( 1U << USER_ROUTE_SHIFT );
  UserRoute * user_route_ptr( UserDB &me,  uint32_t id,  int w ) {
    uint32_t i = 31 - kv_clzw( ( id >> USER_ROUTE_SHIFT ) + 1 ),
             j = id - ( ( ( 1 << i ) - 1 ) << USER_ROUTE_SHIFT );
    if ( this->u_buf[ i ] != NULL ) {
      UserRoute * u_ptr = &this->u_buf[ i ][ j ];
      if ( u_ptr->is_init() )
        return u_ptr;
    }
    return this->init_user_route( me, i, j, id, w );
  }
  void user_route_reset( void ) {
    for ( uint32_t i = 0; i < 24; i++ ) {
      if ( this->u_buf[ i ] != NULL ) {
        uint32_t max_j = USER_ROUTE_BASE << i;
        for ( uint32_t j = 0; j < max_j; j++ ) {
          UserRoute * u_ptr = &this->u_buf[ i ][ j ];
          if ( u_ptr->is_init() )
            u_ptr->reset();
        }
      }
    }
  }
  UserRoute * init_user_route( UserDB &me,  uint32_t i,  uint32_t j,
                               uint32_t id,  int w ) noexcept;
  UserRoute * primary( UserDB &me ) {
    return this->user_route_ptr( me, this->primary_route, 0 );
  }
  double rtt_us( void ) const {
    return (double) this->round_trip_time / 1000.0;
  }
  uint64_t uptime( void ) const {
    return kv::current_monotonic_time_ns() - this->start_mono_time;
  }
  /* whether this peer's session key was ever received */
  bool has_peer_key( void ) const noexcept {
    HashDigest no_key;
    no_key.zero();
    return this->peer_key != no_key;
  }
  /* when to timeout peer for lack of heartbeats */
  uint64_t hb_timeout( void ) const {
    uint64_t ival_ns = sec_to_ns( this->hb_interval + 1 );
    return this->hb_mono_time + ival_ns * 2;
  }
  static bool is_heartbeat_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->hb_timeout() > r2->hb_timeout();
  }
  /* when to allow repeat challenges */
  uint64_t challenge_timeout( void ) const {
    uint32_t count = this->challenge_count;
    if ( count > 7 )
      count = 7;
    uint64_t ival_ns = sec_to_ns( (uint64_t) 1 << count );
    return this->challenge_mono_time + ival_ns;
  }
  static bool is_challenge_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->challenge_timeout() > r2->challenge_timeout();
  }
  /* when to allow repeat subs request */
  uint64_t subs_timeout( void ) const {
    return this->subs_mono_time + sec_to_ns( 5 );
  }
  static bool is_subs_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->subs_timeout() > r2->subs_timeout();
  }
  uint64_t adj_timeout( void ) const {
    return this->adj_req_throttle.mono_time + sec_to_ns( 5 );
  }
  static bool is_adj_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->adj_timeout() > r2->adj_timeout();
  }
  uint64_t mesh_timeout( void ) const {
    return this->mesh_req_throttle.mono_time + sec_to_ns( 5 );
  }
  static bool is_mesh_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->mesh_timeout() > r2->mesh_timeout();
  }
  bool throttle_request( uint32_t inc,  ThrottleState &throttle,
                         uint64_t cur_mono = 0 ) noexcept;
  bool throttle_adjacency( uint32_t inc,  uint64_t cur_mono = 0 ) {
    return this->throttle_request( inc, this->adj_req_throttle, cur_mono );
  }
  bool throttle_mesh( uint32_t inc,  uint64_t cur_mono = 0 ) {
    return this->throttle_request( inc, this->mesh_req_throttle, cur_mono );
  }
  uint64_t ping_timeout( void ) const {
    return this->ping_mono_time + this->ping_timeout_ns;
  }
  static bool is_ping_older( UserBridge *r1,  UserBridge *r2 ) {
    return r1->ping_timeout() > r2->ping_timeout();
  }

  uint32_t make_inbox_subject( char *ibx,  const char *suffix ) {
    uint32_t len = sizeof( _INBOX ) - 1;
    ::memcpy( ibx, _INBOX, len );
    ibx[ len++ ] = '.';
    len += (uint32_t) this->bridge_id.nonce.to_base64( &ibx[ len ] );
    ibx[ len++ ] = '.';
    while ( *suffix != '\0' )
      ibx[ len++ ] = *suffix++;
    ibx[ len ] = '\0';
    return len;
  }
  int printn( const char *fmt, ... ) const noexcept __attribute__((format(printf,2,3)));
  int printf( const char *fmt, ... ) const noexcept __attribute__((format(printf,2,3)));
  int printe( const char *fmt, ... ) const noexcept __attribute__((format(printf,2,3)));
};

/* allocate memory from region that doeesn't allow core dump */
struct UserAllocBuf {
  static const size_t BUF_ALLOC_SIZE = 1024 * 1024;
  UserAllocBuf * next;
  uint8_t      * buf;
  size_t         buf_off;
  void * operator new( size_t, void *ptr ) { return ptr; }
  void operator delete( void *ptr ) { ::free( ptr ); }
  UserAllocBuf() : next( 0 ), buf( 0 ), buf_off( 0 ) {}
  void * alloc( size_t size ) {
    size_t a_size = kv::align<size_t>( size, 16 );
    if ( this->buf_off + a_size > BUF_ALLOC_SIZE )
      return NULL;
    void * p = &this->buf[ this->buf_off ];
    this->buf_off += a_size;
    return p;
  }
};

struct UserRouteList : public kv::DLinkList< UserRoute > {
  uint32_t sys_route_refs;
  UserRouteList() : sys_route_refs( 0 ) {}
};

struct SourceRouteList : public kv::ArrayCount< UserRouteList, 128 > {
  bool is_empty( uint32_t fd ) const {
    return fd >= this->count || this->ptr[ fd ].is_empty();
  }
};

struct UserBridgeTab : public kv::ArrayCount< UserBridge *, 128 > {};

struct MeshRoute {
  MeshRoute       * next,
                  * back;
  TransportRoute  & rte;
  Nonce             b_nonce;
  StringVal         tport_name,
                    mesh_url;
  uint32_t          url_hash;
  uint64_t          conn_mono_time,
                    start_mono_time;
  bool              is_mesh,
                    is_connected;
  void * operator new( size_t, void *ptr ) { return ptr; }
  void operator delete( void *ptr ) { ::free( ptr ); }
  MeshRoute( TransportRoute &r,  const StringVal &tport,  const StringVal &url,
             uint32_t h,  const Nonce &n,  bool is_me )
    : next( 0 ), back( 0 ), rte( r ), b_nonce( n ), tport_name( tport ),
      mesh_url( url ), url_hash( h ), conn_mono_time( 0 ),
      start_mono_time( 0 ), is_mesh( is_me ), is_connected( false ) {}
};

struct MeshDirectList : public kv::DLinkList< MeshRoute > {
  uint64_t last_process_mono;
  MeshDirectList() : last_process_mono( 0 ) {}
  /*void update( UserRoute *u ) noexcept;*/
  void update( TransportRoute &rte,  const StringVal &tport,
               const StringVal &url,  uint32_t h,
               const Nonce &b_nonce,  bool is_mesh = true ) noexcept;
};

typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_heartbeat_older > UserHeartbeatQueue;
typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_challenge_older > UserChallengeQueue;
typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_subs_older >      UserSubsQueue;
typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_adj_older >       UserAdjQueue;
typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_mesh_older >      UserMeshQueue;
typedef struct kv::PrioQueue< UserBridge *,
                        UserBridge::is_ping_older >      UserPingQueue;
typedef struct kv::PrioQueue< UserPendingRoute *,
                        UserPendingRoute::is_pending_older > UserPendingQueue;

/* nonce -> node_ht[ uid ] -> UserBridge */
typedef kv::IntHashTabT< Hash128Elem, uint32_t > NodeHashTab;

struct SubDB;
struct StringTab;
static const uint32_t MY_UID = 0;      /* bridge_tab[ 0 ] reserved for me */
struct UserDB {
  /* my transports */
  TransportTab          transport_tab;    /* transport array */
  ForwardCacheArray     forward_path;/* which tports fwd */
  TransportRoute      * ipc_transport;    /* transport[ 0 ], internal routes */
  kv::EvPoll          & poll;

  /* my identity */
  ConfigTree::User    & user;            /* my user */
  ConfigTree::Service & svc;             /* my service */
  SubDB               & sub_db;          /* my subscriptions */
  StringTab           & string_tab;      /* string const (config, user, tport)*/
  EventRecord         & events;          /* event recorder, what happened when*/
  kv::BitSpace        & router_set;
  uint64_t              start_mono_time, /* monotonic stamp */
                        start_time;      /* set on initialization, used widely*/
  /* my instance */
  UserNonce             bridge_id;       /* user hmac + session nonce */
  DSA                 * svc_dsa,
                      * user_dsa;
  HashDigest          * session_key,     /* session key */
                      * hello_key;       /* svc + user key */
  CnonceRandom        * cnonce;          /* random nonce generator */
  EC25519             * hb_keypair;      /* session keypair for auth */
  Nonce                 uid_csum;        /* xor of link_state nonces */

  /* indexes of node instances */
  NodeHashTab         * node_ht,         /* nonce -> uid */
                      * zombie_ht;       /* timed out nodes */
  kv::UIntHashTab     * host_ht;
  UserBridgeTab         bridge_tab;      /* route array bridge_tab[ uid ] */

  /* index of node identities */
  NodeHashTab         * peer_ht;         /* peer hmac -> pid (peer entry) */
  PeerEntryTab          peer_db;         /* peer_db[ pid ] peer entry secrets */

  /* [ bcast_src ] -> node instance1, node instance2 ... */
  SourceRouteList       route_list;      /* authenticated list through bcast */

  /* queues for timeouts */
  UserHeartbeatQueue    hb_queue;        /* when a HB is expected from peer */
  UserChallengeQueue    challenge_queue; /* throttle auth challenge */
  UserSubsQueue         subs_queue;      /* throttle subs request */
  UserAdjQueue          adj_queue;       /* throttle adjacency request */
  UserMeshQueue         mesh_queue;      /* throttle mesh request */
  UserPingQueue         ping_queue;      /* test pingable */
  UserPendingQueue      pending_queue;   /* retry user/peer resolve */
  AdjPendingList        adjacency_unknown; /* adjacency recv not resolved */
  AdjChangeList         adjacency_change;  /* adjacency send pending */
  MeshDirectList        mesh_pending;    /* mesh connect pending */

  /* cache of peer keys */
  PeerKeyHashTab      * peer_key_ht;     /* index cache by src uid, dest uid */
  PeerKeyCache        * peer_keys;       /* cache of peer keys encrypted */

  /* uid bits */
  kv::BitSpace          uid_authenticated, /* uids authenticated */
                        uid_rtt;           /* uids with ping pending */
  /* system subjects after auth */
  kv::BloomRef          peer_bloom;      /* allow after auth (_S.JOIN, _X.HB) */
  const kv::PeerId    & my_src;

  /* counters, seqnos */
  uint32_t              msg_send_counter[ MAX_PUB_TYPE ],
                        hb_interval,     /* seconds between _X.HB publish */
                        reliability,     /* seconds of send/recv window */
                        next_uid,        /* next_uid available */
                        free_uid_count,  /* num uids freed */
                        uid_auth_count,  /* total trusted nodes */
                        uid_hb_count,    /* total hb / distance zero nones */
                        uid_ping_count,
                        next_ping_uid,
                        host_id,
                        bloom_fail_cnt;
  uint32_t              ping_fail_count,  /* misses before a ping timeout counts */
                        ping_drop_count,  /* misses before a peer is dropped */
                        ping_backoff;     /* timeout doublings on consecutive misses */
  bool                  ping_scan_on_timeout, /* a timeout forces find_inconsistent */
                        ping_defer_syncing;   /* ignore timeouts while adjacency is unresolved */
  uint64_t              ping_timeout_ns;  /* ping timeout before backoff */
  uint32_t              peer_hold_peers;  /* scale the churn hold by peers / this, 0 = fixed */
  bool                  peer_hold_churn;  /* hold peer drops while the topology is changing */
  bool                  hop_sync;         /* missing link state is asked of direct peers */
  kv::BitSpace          hop_pending;      /* direct peers to ask for what they hold */
  uint64_t              peer_orphan_grace_ns,  /* min age before a peer with no route is dropped */
                        peer_orphan_dwell_ns;  /* time with no route before a peer is dropped */
  uint32_t              peer_orphan_backoff;   /* doublings of the dwell per earlier drop */
  uint64_t              peer_add_timeout_ns,  /* base wait between attempts to add a peer */
                        adj_announce_ns,     /* minimum spacing of link state announces, 0 = off */
                        next_announce_mono,  /* when the next announce may go out */
                        announced_link_state, /* the numbers sent in the last announce */
                        announced_sub_seqno,
                        announced_link_sum,
                        announced_sub_sum;
  uint32_t              peer_add_retries;    /* attempts after the first before an add is dropped */
  uint64_t              send_peer_seqno, /* a unique seqno for peer multicast */
                        link_state_seqno,/* seqno of adjacency updates */
                        link_state_sum,  /* sum of all link state seqno */
                        mcast_send_seqno,/* seqno of mcast subjects */
                        hb_ival_ns,      /* heartbeat interval */
                        hb_ival_mask,    /* ping ival = pow2 hb_ival * 1.5 */
                        next_ping_mono,  /* when next ping is sent */
                        last_auth_mono,  /* when last uid was authenticated */
                        last_add_mono,
                        last_rem_mono,
                        converge_time,   /* time of convergence */
                        converge_mono,   /* convergence mono time */
                        consistent_mono,
                        net_converge_time, /* time that network agrees */
                        name_send_seqno,
                        name_send_time,
                        last_idle_check_ns,
                        route_check_mono,
                        bloom_check_mono;
  GlobSeqno             glob_send_seqno; /* seqno by path mcast */
  kv::rand::xoroshiro128plus rand;       /* used to generate bloom seeds */

  /* memory buffers for keys and peer nodes */
  kv::SLinkList<UserAllocBuf> buf_list;  /* secure buf alloc for nodes, keys */

  /* adjacency calculations working space */
  AdjDistance           peer_dist;       /* calc distance between nodes */
  ServiceBuf            my_svc;          /* pub key for service */

  UserDB( kv::EvPoll &p,  ConfigTree::User &u, ConfigTree::Service &s,
          const kv::PeerId &src,  SubDB &sdb,  StringTab &st,  EventRecord &ev,
          kv::BitSpace &rs ) noexcept;
  /* allocate from secure mem */
  void * alloc( size_t size ) {
    void * p;
    if ( this->buf_list.tl == NULL )
      return this->alloc_slow( size );
    if ( (p = this->buf_list.tl->alloc( size )) == NULL )
      return this->alloc_slow( size );
    return p;
  }
  void * alloc_slow( size_t size ) noexcept;

  template<class Obj> /* puts objs in secure area */
  Obj *make_secure_obj( void ) {
    return new ( this->alloc( sizeof( Obj ) ) ) Obj();
  }
  UserBridge *make_user_bridge( size_t len,  PeerEntry &peer,
                                kv::BloomDB &db,  uint32_t seed ) {
    return new ( this->alloc( len ) ) UserBridge( peer, db, seed,
                                                  this->msg_send_counter );
  }
  PeerEntry *make_peer_entry( size_t len ) {
    return new ( this->alloc( len ) ) PeerEntry();
  }
  void update_link_state_seqno( uint64_t &old_val,  uint32_t new_val ) {
    this->link_state_sum -= old_val;
    this->link_state_sum += new_val;
    old_val = new_val;
  }
  /* release secure mem */
  void release_alloc( void ) noexcept;

  uint32_t next_tport_id( void ) const { return this->transport_tab.count; }
  uint32_t next_svc_id( uint32_t f ) const { return ( f & TPORT_IS_IPC ) ? 0 :
                                                    this->next_tport_id(); }
  bool init( const CryptPass &pwd,  ConfigTree &tree ) noexcept;

  void calc_hello_key( uint64_t start_time, const HmacDigest &user_hmac,
                       HashDigest &ha ) noexcept;
  void calc_secret_hmac( UserBridge &n,  PolyHmacDigest &secret_hmac ) noexcept;

  void find_inbox_peer( UserBridge &n,  UserRoute &u_rte ) noexcept;

  static uint32_t make_host_id( const ConfigTree::User & user ) {
    return kv_crc_c( user.user.val, user.user.len,
                     kv_crc_c( user.create.val, user.create.len, 0 ) );
  }
  static uint32_t make_host_id( const PeerEntry & user ) {
    return kv_crc_c( user.user.val, user.user.len,
                     kv_crc_c( user.create.val, user.create.len, 0 ) );
  }

  struct InboxPub {
    UserBridge       & n;
    const char       * sub;
    size_t             sublen;
    uint32_t           subj_hash;
    const void       * msg;
    size_t             msglen;
    const void       * frag;
    size_t             frag_size;
    kv::BPData       * data;
    const kv::PeerId * src_route;
    UserRoute        * u_ptr;

    InboxPub( UserBridge &dest,  const char *s,  size_t slen,
              uint32_t h,  const void *m,  size_t mlen,
              const void *f = NULL,  size_t fsize = 0 ) :
      n( dest ), sub( s ), sublen( slen ), subj_hash( h ),
      msg( m ), msglen( mlen ), frag( f ), frag_size( fsize ),
      data( 0 ), src_route( 0 ), u_ptr( 0 ) {}
  };
  /* use primary route for inbox */
  bool forward_to_primary_inbox( UserBridge &n,  InboxBuf &ibx,  uint32_t h,
                                 const void *msg,  size_t msglen ) {
    InboxPub p( n, ibx.buf, ibx.len(), h, msg, msglen );
    p.src_route = &this->my_src;
    p.u_ptr     = n.primary( *this );
    return this->forward_to( p );
  }
  bool forward_to_primary_inbox( UserBridge &n,  InboxBuf &ibx,  uint32_t h,
                                 const void *msg,  size_t msglen,
                                 const kv::PeerId &src_route  ) {
    InboxPub p( n, ibx.buf, ibx.len(), h, msg, msglen );
    p.src_route = &src_route;
    p.u_ptr     = n.primary( *this );
    return this->forward_to( p );
  }
  bool forward_to_inbox( UserBridge &n,  InboxBuf &ibx,  uint32_t h,
                         const void *msg,  size_t msglen,
                         kv::BPData *data,  const void *frag,
                         size_t frag_size,  const kv::PeerId &src_route,
                         UserRoute * u_ptr ) {
    InboxPub p( n, ibx.buf, ibx.len(), h, msg, msglen, frag, frag_size );
    p.data      = data;
    p.src_route = &src_route;
    p.u_ptr     = u_ptr;
    return this->forward_to( p );
  }
  bool forward_to_inbox( UserBridge &n,  const char *sub,  size_t sublen,
                         uint32_t h,  const void *msg,  size_t msglen,
                         kv::BPData *data,  const void *frag,
                         size_t frag_size,  const kv::PeerId &src_route,
                         UserRoute * u_ptr ) {
    InboxPub p( n, sub, sublen, h, msg, msglen, frag, frag_size );
    p.data      = data;
    p.src_route = &src_route;
    p.u_ptr     = u_ptr;
    return this->forward_to( p );
  }
  bool forward_to_primary_inbox( UserBridge &n,  InboxBuf &ibx,  uint32_t h,
                                 const void *msg,  size_t msglen,
                                 kv::BPData *data,  const void *frag,
                              size_t frag_size,  const kv::PeerId &src_route ) {
    InboxPub p( n, ibx.buf, ibx.len(), h, msg, msglen, frag, frag_size );
    p.data      = data;
    p.src_route = &src_route;
    p.u_ptr     = n.primary( *this );
    return this->forward_to( p );
  }
  bool forward_to_primary_inbox( UserBridge &n,  const char *sub, size_t sublen,
                                uint32_t h,  const void *msg,  size_t msglen ) {
    InboxPub p( n, sub, sublen, h, msg, msglen );
    p.src_route = &this->my_src;
    p.u_ptr     = n.primary( *this );
    return this->forward_to( p );
  }
  bool forward_to_primary_inbox( UserBridge &n,  const char *sub, size_t sublen,
                                 uint32_t h,  const void *msg,  size_t msglen,
                                 kv::BPData *data,  const void *frag,
                               size_t frag_size, const kv::PeerId &src_route ) {
    InboxPub p( n, sub, sublen, h, msg, msglen, frag, frag_size );
    p.data      = data;
    p.src_route = &src_route;
    p.u_ptr     = n.primary( *this );
    return this->forward_to( p );
  }
  /* use route that request used (n.user_route) for reply */
  bool forward_to_inbox( UserBridge &n,  InboxBuf &ibx,  uint32_t h,
                         const void *msg, size_t msglen ) {
    InboxPub p( n, ibx.buf, ibx.len(), h, msg, msglen );
    p.src_route = &this->my_src;
    p.u_ptr     = n.user_route;
    return this->forward_to( p );
  }
  bool forward_to_inbox( UserBridge &n,  const char *sub,  size_t sublen,
                         uint32_t h,  const void *msg, size_t msglen,
                         kv::BPData *data ) {
    InboxPub p( n, sub, sublen, h, msg, msglen );
    p.data      = data;
    p.src_route = &this->my_src;
    p.u_ptr     = n.user_route;
    return this->forward_to( p );
  }
  bool forward_to( UserBridge &n,  const char *sub,  size_t sublen,
                   uint32_t h,  const void *msg, size_t msglen,
                   UserRoute *u_ptr ) {
    InboxPub p( n, sub, sublen, h, msg, msglen );
    p.src_route = &this->my_src;
    p.u_ptr = u_ptr;
    return this->forward_to( p );
  }
  bool forward_to( InboxPub &p ) noexcept;

  PeerEntry *make_peer( const StringVal &user, const StringVal &svc,
                        const StringVal &create,
                        const StringVal &expires ) noexcept;
  PeerEntry *find_peer( const char *u,  uint32_t ulen,
                        const char *c,  uint32_t clen,
                        const char *e,  uint32_t elen,
                        const HmacDigest &hmac ) noexcept;
  PeerEntry * find_peer( const MsgHdrDecoder &dec,
                         const HmacDigest &hmac ) noexcept;
  void release( void ) noexcept;

  /* heartbeat.cpp */
  void hello_hb( void ) noexcept;
  void bye_hb( void ) noexcept;
  void interval_hb( uint64_t cur_mono,  uint64_t cur_time ) noexcept;
  void push_hb_time( TransportRoute &rte,  uint64_t time,
                     uint64_t mono ) noexcept;
  void make_hb( TransportRoute &rte,  PublishType u_type,
                uint32_t h,  MsgCat &m ) noexcept;
  bool on_link( const MsgFramePublish &pub,  UserBridge &n,
                MsgHdrDecoder &dec ) noexcept;
  bool on_heartbeat( const MsgFramePublish &pub,  UserBridge &n,
                     MsgHdrDecoder &dec ) noexcept;
  void mcast_sync( TransportRoute &rte ) noexcept;
  bool hb_adjacency_request( UserBridge &n,  const MsgHdrDecoder &dec,
                             AdjacencyRequest type,  uint32_t &cnt ) noexcept;
  bool recv_mcast_sync_request( MsgFramePublish &pub,  UserBridge &n,
                                const MsgHdrDecoder &dec ) noexcept;
  bool recv_mcast_sync_result( MsgFramePublish &pub,  UserBridge &n,
                               const MsgHdrDecoder &dec ) noexcept;
  void interval_ping( uint64_t curr_mono,  uint64_t curr_time ) noexcept;
  void set_ping_params( uint64_t timeout_ns,  uint64_t fail_count,
                        uint64_t drop_count,  uint64_t backoff,
                        bool scan_on_timeout,  bool defer_syncing ) noexcept;
  void set_peer_hold_params( uint64_t hold_peers,  bool hold_churn ) noexcept;
  void set_orphan_params( uint64_t grace_ns,  uint64_t dwell_ns,
                          uint64_t backoff ) noexcept;
  void set_converge_params( uint64_t add_timeout_ns,  uint64_t add_retries,
                            uint64_t announce_ns ) noexcept;
  /* the whole budget of one pending peer add: each wait grows by peer_add_timeout */
  uint64_t peer_add_total_ns( void ) const noexcept {
    uint64_t r = this->peer_add_retries;
    return this->peer_add_timeout_ns * r * ( r + 1 ) / 2;
  }
  /* adjacency_announce: due when the numbers changed since the last announce,
   * or while this node is still waiting for a peer or for adjacency */
  bool announce_is_due( void ) const noexcept {
    if ( this->pending_queue.num_elems != 0 || ! this->adjacency_unknown.is_empty() )
      return true;
    return this->link_state_seqno     != this->announced_link_state ||
           this->sub_db.sub_seqno     != this->announced_sub_seqno ||
           this->link_state_sum       != this->announced_link_sum ||
           this->sub_db.sub_seqno_sum != this->announced_sub_sum;
  }
  void announce_adjacency( uint64_t current_mono_time ) noexcept;
  /* peers are not dropped while the topology is still changing: the window is
   * a quarter of the heartbeat timeout, scaled by the number of peers */
  uint64_t churn_hold_mono( void ) const noexcept {
    uint64_t t    = this->last_add_mono,
             hold = ( sec_to_ns( this->hb_interval * 2 ) + sec_to_ns( 1 ) ) / 4;
    if ( this->converge_mono > t )
      t = this->converge_mono;
    if ( this->peer_hold_peers != 0 && this->uid_auth_count > this->peer_hold_peers )
      hold *= this->uid_auth_count / this->peer_hold_peers;
    return t + hold;
  }
  /* whether a peer may be dropped, and ping misses may count: false while
   * the topology is still changing when peer_hold_churn is set */
  bool peer_drop_allowed( uint64_t current_mono_time ) const noexcept {
    return ! this->peer_hold_churn || current_mono_time >= this->churn_hold_mono();
  }
  /* the ping timeout, doubled for each consecutive miss up to ping_backoff */
  uint64_t ping_ival( const UserBridge &n ) const noexcept {
    uint64_t ival  = this->ping_timeout_ns,
              shift = this->ping_backoff;
    if ( shift > n.ping_fail_count )
      shift = n.ping_fail_count;
    return ival << shift;
  }
  void send_ping_request( UserBridge &n ) noexcept;
  /* hop by hop link state: ask a direct peer, not the peer the state belongs to */
  bool hop_is_direct( UserBridge &n ) noexcept;
  void hop_sync_mark( UserBridge &n ) noexcept;
  void hop_sync_mark_neighbours( uint32_t except_uid ) noexcept;
  bool hop_sync_push( void ) noexcept;
  bool recv_ping_request( MsgFramePublish &pub,  UserBridge &n,
                          const MsgHdrDecoder &dec,
                          bool is_mcast_ping = false ) noexcept;
  bool recv_pong_result( MsgFramePublish &pub,  UserBridge &n,
                         const MsgHdrDecoder &dec ) noexcept;
  int64_t min_skew( UserBridge &n ) {
    if ( n.skew_upd == 0 )
      return n.clock_skew;
    return this->get_min_skew( n, 0 );
  }
  int64_t get_min_skew( UserBridge &n,  uint32_t i ) noexcept;
  void mcast_name( NameSvc &name ) noexcept;
  void send_name_advert( NameSvc &name,  TransportRoute &rte,
                         NameInbox *inbox ) noexcept;
  void on_name_svc( NameSvc &name,  CabaMsg *msg ) noexcept;
  /* auth.cpp */
  bool compare_version( UserBridge &n, MsgHdrDecoder &dec ) noexcept;
  bool on_inbox_auth( const MsgFramePublish &pub,  UserBridge &n,
                      MsgHdrDecoder &dec ) noexcept;
  bool on_bye( const MsgFramePublish &pub,  UserBridge &n,
               const MsgHdrDecoder &dec ) noexcept;
  bool recv_challenge( const MsgFramePublish &pub,  UserBridge &n,
                       const MsgHdrDecoder &dec, AuthStage stage ) noexcept;
  bool send_challenge( UserBridge &n,  AuthStage stage ) noexcept;
  bool send_trusted( const MsgFramePublish &pub,  UserBridge &n,
                     MsgHdrDecoder &dec ) noexcept;
  bool recv_trusted( const MsgFramePublish &pub,  UserBridge &n,
                     MsgHdrDecoder &dec ) noexcept;
  /* user_db.cpp */
  void check_user_timeout( uint64_t current_mono_time,
                           uint64_t current_time ) noexcept;
  bool converge_network( uint64_t current_mono_time,
                         uint64_t current_time, bool req_timeout ) noexcept;
  void finish_converge_network( uint64_t current_mono_time,
                                uint64_t current_time ) noexcept;
  void find_inconsistent( uint64_t current_mono_time,
                          uint64_t current_time ) noexcept;
  UserBridge * lookup_bridge( MsgFramePublish &pub,
                              const MsgHdrDecoder &dec ) noexcept;
  UserBridge * lookup_user( MsgFramePublish &pub,
                            const MsgHdrDecoder &dec ) noexcept;
  void update_host_id( UserBridge &n,  const MsgHdrDecoder &dec ) noexcept;
  void update_host_id( UserBridge *n,  uint32_t host_id ) noexcept;
  void add_user_route( UserBridge &n,  TransportRoute &rte,
                       const kv::PeerId &pid,  const MsgHdrDecoder &dec,
                       const UserRoute *src ) noexcept;
  UserBridge * add_user( TransportRoute &rte,  const UserRoute *src,
                         const kv::PeerId &pid,  const UserNonce &b_nonce,
                         PeerEntry &peer,  uint64_t start,
                         const MsgHdrDecoder &dec,
                         HashDigest &hello ) noexcept;
  UserBridge * add_user2( const UserNonce &user_bridge_id,  
                          PeerEntry &peer,  uint64_t start,
                          HashDigest &hello,  uint32_t host_id ) noexcept;
  bool check_uid_csum( const UserBridge &n,  const Nonce &peer_csum ) noexcept;
  void set_ucast_url( UserRoute &u_rte, const MsgHdrDecoder &dec,
                      const char *src ) noexcept;
  void set_ucast_url( UserRoute &u_rte, const UserRoute *ucast_src,
                      const char *src ) noexcept;
  void set_ucast_url( UserRoute &u_rte, const char *url,  size_t url_len,
                      const char *src ) noexcept;
  void set_mesh_url( UserRoute &u_rte, const MsgHdrDecoder &dec,
                     const char *src ) noexcept;
  void find_adjacent_routes( void ) noexcept;
  enum { CHK_NO_PATH=1, CHK_INVALID=2, CHK_NULL_BLOOM=4, CHK_FD_NOT_SET=8 };
  struct CheckState { uint32_t uid, state; };
  uint32_t check_blooms( uint32_t max_check_size,  CheckState *check ) noexcept;
  void process_mesh_pending( uint64_t curr_mono ) noexcept;
  UserBridge * closest_peer_route( TransportRoute &rte,  UserBridge &n,
                                   uint32_t &cost ) noexcept;
  uint32_t new_uid( void ) noexcept;
  uint32_t random_uid_walk( void ) noexcept;
  void retire_source( TransportRoute &rte,  uint32_t fd ) noexcept;
  void add_bloom_routes( UserBridge &n,  TransportRoute &rte ) noexcept;
  void add_transport( TransportRoute &rte ) noexcept;
  void add_inbox_route( UserBridge &n,  UserRoute *primary ) noexcept;
  void remove_inbox_route( UserBridge &n ) noexcept;
  void add_authenticated( UserBridge &n,  const MsgHdrDecoder &dec,
                          AuthStage stage,  UserBridge *src ) noexcept;
  /* no_route: the drop is for lack of a route, so it advances the backoff */
  void remove_authenticated( UserBridge &n,  AuthStage bye,
                             bool no_route = false ) noexcept;

  /* link_state.cpp */
  void save_unauthorized_adjacency( MsgFramePublish &fpub ) noexcept;
  void print_adjacency( const char *s,  UserBridge &n ) noexcept;
  void save_unknown_adjacency( UserBridge &n,  TransportRoute &rte,
                               uint64_t seqno,  AdjacencyRec *recs,
                               bool is_change ) noexcept;
  void add_unknown_adjacency( UserBridge *n,  Nonce *b_nonce ) noexcept;
  void clear_unknown_adjacency( UserBridge &n ) noexcept;
  void remove_adjacency( UserBridge &n ) noexcept;

  UserBridge *close_source_route( uint32_t fd ) noexcept;
  void push_source_route( UserBridge &n ) noexcept;
  void push_user_route( UserBridge &n,  UserRoute &u_rte ) noexcept;
  bool is_peer_sock_valid( const kv::PeerId &pid ) noexcept;
  void pop_source_route( UserBridge &n ) noexcept;
  /*bool check_bloom_route( TransportRoute &rte,  uint32_t fd ) noexcept;
  bool check_bloom_route2( void ) noexcept;*/
  void push_connected_user_route( UserBridge &n,  UserRoute &u_rte ) noexcept;
  void set_connected_user_route( UserBridge &n,  UserRoute &u_rte ) noexcept;
  void pop_user_route( UserBridge &n,  UserRoute &u_rte ) noexcept;

  void send_adjacency_change( void ) noexcept;
  size_t adjacency_size( UserBridge *sync ) noexcept;
  void adjacency_submsg( UserBridge *sync,  MsgCat &m ) noexcept;
  bool recv_adjacency_change( const MsgFramePublish &pub,  UserBridge &n,
                              MsgHdrDecoder &dec ) noexcept;
  AdjacencyRec * apply_adjacency_change( UserBridge &n,
                                         AdjacencyRec *rec_list ) noexcept;
  bool add_adjacency_change( UserBridge &n,  AdjacencyRec &rec ) noexcept;
  bool send_adjacency( UserBridge &n,  UserBridge *sync,  InboxBuf &ibx,
                       uint64_t time_val,  uint32_t reas,  int which ) noexcept;
  bool send_adjacency_request( UserBridge &n,  AdjacencyRequest reas ) noexcept;
  /*bool send_adjacency_request2( UserBridge &n, AdjacencyRequest reas ) noexcept;*/
  bool recv_adjacency_request( const MsgFramePublish &pub,  UserBridge &n,
                               MsgHdrDecoder &dec ) noexcept;
  bool recv_adjacency_result( const MsgFramePublish &pub,  UserBridge &n,
                              MsgHdrDecoder &dec ) noexcept;
  /* peer.cpp */
  /* sync info about peer n to send to inbox of dest */
  void make_peer_sync_msg( UserBridge &dest,  UserBridge &n,
                           const char *sub,  size_t sublen,  uint32_t h,
                           MsgCat &m,  uint32_t hops ) noexcept;
  bool recv_sync_request( const MsgFramePublish &pub,  UserBridge &n,
                          const MsgHdrDecoder &dec ) noexcept;

  /* use src.sesion_key, src.nonce, dest.nonce to create another private key */
  void get_peer_key2( uint32_t src_uid,  const Nonce &dest_nonce,
                      HashDigest &hash ) noexcept;
  void get_peer_key( uint32_t src_uid,  uint32_t dest_id,
                     HashDigest &hash ) noexcept;
  /* decode peer data from a sync message */
  bool decode_peer_msg( UserBridge &from_n,  const MsgHdrDecoder &dec,
                        UserNonce &sync_bridge_id,  HashDigest &ha1,
                        UserBridge *&user_n,  UserBuf *user,
                        uint64_t &start ) noexcept;
  /* create a peer bridge from a sync message */
  UserBridge * make_peer_session( const MsgFramePublish &pub,
                                  UserBridge &from_n,
                                  const MsgHdrDecoder &dec,
                                  UserBridge *user_n ) noexcept;

  /* recv a list of peers, bridge ids and user names */
  bool recv_peer_db( const MsgFramePublish &pub,  UserBridge &n,
                     MsgHdrDecoder &dec,  AuthStage stage ) noexcept;
  bool make_peer_db_msg( UserBridge &n,  const char *sub,  size_t sublen,
                         uint32_t h,  MsgCat &m ) noexcept;
  size_t peer_db_size( UserBridge &n,  bool is_adj_req = false ) noexcept;
  void peer_db_submsg( UserBridge &n,  MsgCat &m,
                       bool is_adj_req = false ) noexcept;
  /* send peer db to inbox of peer */
  void send_peer_db( UserBridge &n ) noexcept;

  /* recv _Z.ADD, _I.Nonce.ADD_RTE messages for new peers */
  bool recv_peer_add( const MsgFramePublish &pub,  UserBridge &n,
                      MsgHdrDecoder &dec,  AuthStage stage ) noexcept;
  bool recv_add_route( const MsgFramePublish &pub,  UserBridge &n,
                       MsgHdrDecoder &dec ) noexcept;
  bool recv_sync_result( const MsgFramePublish &pub,  UserBridge &n,
                         MsgHdrDecoder &dec ) noexcept;
  /* send _Z.ADD message to add peers except source */
  void send_peer_add( UserBridge &n,
                      const TransportRoute *except_rte = NULL ) noexcept;
  /* send _Z.DEL message to del peers */
  void send_peer_del( UserBridge &n ) noexcept;
  bool recv_peer_del( const MsgFramePublish &pub,  UserBridge &n,
                      const MsgHdrDecoder &dec ) noexcept;

  /* recv and construct mesh db */
  bool recv_mesh_db( const MsgFramePublish &pub,  UserBridge &n,
                     MsgHdrDecoder &dec ) noexcept;
  bool recv_ucast_db( const MsgFramePublish &pub,  UserBridge &n,
                      MsgHdrDecoder &dec ) noexcept;
  size_t mesh_db_size( TransportRoute &rte,  UrlDBFilter &filter,
                       Nonce &csum ) noexcept;
  size_t ucast_db_size( TransportRoute &rte,  UrlDBFilter &filter ) noexcept;
  bool filter_db_size( UrlDBFilter &filter ) noexcept;
  void mesh_db_submsg( TransportRoute &rte,  UrlDBFilter &filter,
                       MsgCat &m ) noexcept;
  void ucast_db_submsg( TransportRoute &rte,  UrlDBFilter &filter,
                        MsgCat &m ) noexcept;
  bool recv_mesh_request( const MsgFramePublish &pub,  UserBridge &n,
                          MsgHdrDecoder &dec ) noexcept;
  bool recv_mesh_result( const MsgFramePublish &pub,  UserBridge &n,
                         MsgHdrDecoder &dec ) noexcept;
  bool send_mesh_request( UserBridge &n,  MsgHdrDecoder &dec,
                          const Nonce &peer_csum ) noexcept;

  /* try to resolve unknown peers and adjacency */
  void process_unknown_adjacency( uint64_t current_mono_time ) noexcept;
  UserPendingRoute * find_pending_peer( const Nonce &b_nonce,
                                        const PendingUid &puid ) noexcept;
  bool start_pending_peer( const Nonce &b_nonce,  UserBridge &n,
                           bool delay,  const StringVal &user_sv,
                           PeerSyncReason reas ) noexcept;
  UserPendingRoute * start_pending_adj( AdjPending &adj, 
                                        UserBridge &n ) noexcept;
  void process_pending_peer( uint64_t current_mono_time ) noexcept;
  bool request_pending_peer( UserPendingRoute &p,
                             uint64_t current_mono_time ) noexcept;
  void remove_pending_peer( const Nonce *b_nonce,  uint64_t pseqno ) noexcept;

  /* _I.<nonce b64>. */
  static const size_t INBOX_PREFIX_SIZE = sizeof( _INBOX "." ) - 1;
  static const size_t INBOX_BASE_SIZE   = INBOX_PREFIX_SIZE + NONCE_B64_LEN + 1;

  UserBridge *is_inbox_sub( const char *sub,  size_t len ) {
    if ( len > INBOX_BASE_SIZE && /* must have _I.Nonce. */
         ::memcmp( sub, _INBOX ".", INBOX_PREFIX_SIZE ) == 0 ) {
      Nonce    n;
      size_t   pos;
      uint32_t uid;
      n.from_base64( &sub[ INBOX_PREFIX_SIZE ] );
      if ( this->node_ht->find( n, pos, uid ) )
        return this->bridge_tab[ uid ];
    }
    return NULL;
  }

  bool bcast_send( kv::EvPublish &pub ) noexcept;
  bool mcast_send( kv::EvPublish &pub,  uint8_t path_select ) noexcept;
  bool bcast_pub( const MsgFramePublish &pub, const UserBridge &n,
                  const MsgHdrDecoder &dec ) noexcept;
  bool mcast_pub( const MsgFramePublish &pub, UserBridge &n,
                  const MsgHdrDecoder &dec ) noexcept;
  void debug_uids( kv::BitSpace &uids,  Nonce &csum ) noexcept;
  const char * uid_names( const kv::BitSpace &uids,  char *buf,
                          size_t buflen ) noexcept;
  const char * uid_names( const kv::UIntBitSet &uids,  uint32_t max_uid,
                          char *buf,  size_t buflen ) noexcept;
  bool write_hostid_cache( void ) noexcept;
  bool read_hostid_cache( void ) noexcept;
};

}
}
#endif
