#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#ifdef BASELINE
#include "baseline-compatible.cc"
#else
#include "patched-v2.cc"
#endif

// The parent/action sink is the only mock. The entire text-field implementation,
// GtkEntryBuffer, ATK vtables, GObject signals and Flutter codec are real.
struct Action { FlutterSemanticsAction kind; gint64 base=-999, extent=-999; std::string text; };
static std::vector<Action> actions;
G_DEFINE_TYPE(FlAccessibleNode, fl_accessible_node, ATK_TYPE_OBJECT)
static void sink(FlAccessibleNode*, FlutterSemanticsAction kind, GBytes* data) {
  Action a; a.kind=kind;
  if(data) {
    g_autoptr(FlStandardMessageCodec) codec=fl_standard_message_codec_new();
    g_autoptr(FlValue) value=fl_message_codec_decode_message(FL_MESSAGE_CODEC(codec),data,nullptr);
    g_assert_nonnull(value);
    if(kind==kFlutterSemanticsActionSetSelection) {
      a.base=fl_value_get_int(fl_value_lookup_string(value,"base"));
      a.extent=fl_value_get_int(fl_value_lookup_string(value,"extent"));
    } else if(kind==kFlutterSemanticsActionSetText) a.text=fl_value_get_string(value);
  }
  actions.push_back(a);
}
static void set_property(GObject*,guint,const GValue*,GParamSpec*) {}
static void get_property(GObject*,guint,GValue*,GParamSpec*) {}
static void fl_accessible_node_class_init(FlAccessibleNodeClass* klass) {
  klass->perform_action=sink;
  auto* c=G_OBJECT_CLASS(klass);c->set_property=set_property;c->get_property=get_property;
  g_object_class_install_property(c,1,g_param_spec_object("engine","engine","engine",G_TYPE_OBJECT,G_PARAM_READWRITE));
  g_object_class_install_property(c,2,g_param_spec_int64("view-id","view-id","view-id",G_MININT64,G_MAXINT64,0,G_PARAM_READWRITE));
  g_object_class_install_property(c,3,g_param_spec_int("node-id","node-id","node-id",G_MININT,G_MAXINT,0,G_PARAM_READWRITE));
}
static void fl_accessible_node_init(FlAccessibleNode*) {}
void fl_accessible_node_perform_action(FlAccessibleNode* n,FlutterSemanticsAction a,GBytes* b) {FL_ACCESSIBLE_NODE_GET_CLASS(n)->perform_action(n,a,b);}
void fl_accessible_node_set_value(FlAccessibleNode* n,const gchar* s) {FL_ACCESSIBLE_NODE_GET_CLASS(n)->set_value(n,s);}
void fl_accessible_node_set_text_selection(FlAccessibleNode* n,gint b,gint e) {FL_ACCESSIBLE_NODE_GET_CLASS(n)->set_text_selection(n,b,e);}

static int finalized=0;
static void weak(gpointer,GObject*) {++finalized;}
struct Fixture {
  FlAccessibleNode* node=fl_accessible_text_field_new(nullptr,123,1);
  Fixture(const char* text) {g_object_weak_ref(G_OBJECT(node),weak,nullptr);fl_accessible_node_set_value(node,text);actions.clear();}
  ~Fixture(){g_object_unref(node);}
  AtkText* text(){return ATK_TEXT(node);}
  AtkEditableText* edit(){return ATK_EDITABLE_TEXT(node);}
};
static void selection(Fixture& f,int start,int end,const char* expected) {
  gint a=-99,b=-99;g_autofree gchar* s=atk_text_get_selection(f.text(),0,&a,&b);
  g_assert_cmpint(a,==,start);g_assert_cmpint(b,==,end);g_assert_cmpstr(s,==,expected);
}
static void last_selection(int b,int e) {
  g_assert_false(actions.empty());const auto& a=actions.back();g_assert_cmpint(a.kind,==,kFlutterSemanticsActionSetSelection);g_assert_cmpint(a.base,==,b);g_assert_cmpint(a.extent,==,e);
}
static int probe() {
  std::string s;for(int i=0;i<127;++i)s+="😀";s+='a';Fixture f(s.c_str());fl_accessible_node_set_text_selection(f.node,0,255);
  gint b=-1,e=-1;g_autofree gchar* value=atk_text_get_selection(f.text(),0,&b,&e);
  const gint count=atk_text_get_character_count(f.text()),caret=atk_text_get_caret_offset(f.text());
  std::printf("{\"characters\":%d,\"caret\":%d,\"start\":%d,\"end\":%d}\n",count,caret,b,e);
  return count==128&&caret==128&&b==0&&e==128&&value&&s==value?0:1;
}
int main(int argc,char** argv) {
  if(argc==2&&std::strcmp(argv[1],"--probe")==0)return probe();
  g_assert_cmpint(argc,==,1);
  int cases=0;
  {Fixture f("A😀é👩‍💻Z");fl_accessible_node_set_text_selection(f.node,1,3);selection(f,1,2,"😀");g_assert_cmpint(atk_text_get_caret_offset(f.text()),==,2);++cases;}
  {Fixture f("A😀B");fl_accessible_node_set_text_selection(f.node,4,1);selection(f,1,3,"😀B");g_assert_cmpint(atk_text_get_caret_offset(f.text()),==,1);++cases;}
  {Fixture f("שלום مرحبا");fl_accessible_node_set_text_selection(f.node,0,10);selection(f,0,10,"שלום مرحبا");++cases;}
  {Fixture f("A😀B");int moved=-9,events=0;g_signal_connect(f.node,"text-caret-moved",G_CALLBACK(+[](AtkText*,gint x,gpointer p){*static_cast<int*>(p)=x;}),&moved);g_signal_connect(f.node,"text-selection-changed",G_CALLBACK(+[](AtkText*,gpointer p){++*static_cast<int*>(p);}),&events);fl_accessible_node_set_text_selection(f.node,1,3);g_assert_cmpint(moved,==,2);g_assert_cmpint(events,==,1);fl_accessible_node_set_text_selection(f.node,1,3);g_assert_cmpint(events,==,1);++cases;}
  {Fixture f("A😀B");for(auto pair:std::vector<std::pair<int,int>>{{0,2},{2,3},{0,5},{-2,1},{-1,-1}}){fl_accessible_node_set_text_selection(f.node,pair.first,pair.second);g_assert_cmpint(atk_text_get_caret_offset(f.text()),==,-1);g_assert_cmpint(atk_text_get_n_selections(f.text()),==,0);}++cases;}
  {Fixture f("");fl_accessible_node_set_text_selection(f.node,0,0);g_assert_cmpint(atk_text_get_caret_offset(f.text()),==,0);g_assert_true(atk_text_set_caret_offset(f.text(),0));last_selection(0,0);++cases;}
  {Fixture f("A😀B");g_assert_true(atk_text_set_caret_offset(f.text(),2));last_selection(3,3);++cases;}
  {Fixture f("A😀B");g_assert_true(atk_text_set_selection(f.text(),0,3,1));last_selection(4,1);++cases;}
  {Fixture f("A😀B");fl_accessible_node_set_text_selection(f.node,1,1);g_assert_true(atk_text_add_selection(f.text(),1,2));last_selection(1,3);++cases;}
  {Fixture f("A😀B");fl_accessible_node_set_text_selection(f.node,1,3);g_assert_true(atk_text_remove_selection(f.text(),0));last_selection(3,3);++cases;}
  {Fixture f("A😀B");for(int offset:{-1,4,G_MAXINT}){g_assert_false(atk_text_set_caret_offset(f.text(),offset));g_assert_false(atk_text_set_selection(f.text(),0,0,offset));}g_assert_true(actions.empty());++cases;}
  {Fixture f("A😀B");atk_editable_text_copy_text(f.edit(),1,2);g_assert_cmpuint(actions.size(),==,2);g_assert_cmpint(actions[0].base,==,1);g_assert_cmpint(actions[0].extent,==,3);g_assert_cmpint(actions[1].kind,==,kFlutterSemanticsActionCopy);++cases;}
  {Fixture f("A😀B");atk_editable_text_cut_text(f.edit(),1,2);g_assert_cmpuint(actions.size(),==,2);g_assert_cmpint(actions[0].extent,==,3);g_assert_cmpint(actions[1].kind,==,kFlutterSemanticsActionCut);++cases;}
  {Fixture f("A😀B");atk_editable_text_paste_text(f.edit(),2);g_assert_cmpuint(actions.size(),==,2);g_assert_cmpint(actions[0].base,==,3);g_assert_cmpint(actions[1].kind,==,kFlutterSemanticsActionPaste);++cases;}
  {Fixture f("A😀B");atk_editable_text_copy_text(f.edit(),0,4);atk_editable_text_cut_text(f.edit(),0,4);atk_editable_text_paste_text(f.edit(),4);g_assert_true(actions.empty());++cases;}
  {Fixture f("A😀B");gint position=2;atk_editable_text_insert_text(f.edit(),"😀X",4,&position);g_assert_cmpint(position,==,3);g_assert_cmpstr(actions[0].text.c_str(),==,"A😀😀B");last_selection(5,5);++cases;}
  {Fixture f("A😀B");gint position=2;atk_editable_text_insert_text(f.edit(),"é",3,&position);g_assert_cmpint(position,==,4);g_assert_cmpstr(actions[0].text.c_str(),==,"A😀éB");last_selection(5,5);++cases;}
  {Fixture f("A😀B");gint position=2;atk_editable_text_insert_text(f.edit(),"😀",3,&position);g_assert_true(actions.empty());g_assert_cmpint(position,==,2);++cases;}
  {Fixture f("A😀B");gint position=4;atk_editable_text_insert_text(f.edit(),"x",1,&position);g_assert_true(actions.empty());++cases;}
  {Fixture f("A😀B");atk_editable_text_delete_text(f.edit(),1,2);g_assert_cmpstr(actions[0].text.c_str(),==,"AB");last_selection(1,1);++cases;}
  {Fixture f("A😀B");atk_editable_text_delete_text(f.edit(),2,-1);g_assert_cmpstr(actions[0].text.c_str(),==,"A😀");last_selection(3,3);++cases;}
  {Fixture f("A😀B");atk_editable_text_delete_text(f.edit(),2,1);atk_editable_text_delete_text(f.edit(),0,4);g_assert_true(actions.empty());++cases;}
  {Fixture f("😀é👩‍💻");const int offsets[]={0,2,3,4,6,7,9};for(int i=0;i<7;++i){fl_accessible_node_set_text_selection(f.node,offsets[i],offsets[i]);g_assert_cmpint(atk_text_get_caret_offset(f.text()),==,i);g_assert_true(atk_text_set_caret_offset(f.text(),i));last_selection(offsets[i],offsets[i]);}++cases;}
  g_assert_cmpint(finalized,==,cases);g_assert_cmpint(probe(),==,0);g_assert_cmpint(finalized,==,cases+1);
  std::printf("{\"passed\":true,\"cases\":%d,\"finalized\":%d}\n",cases,finalized);
}
