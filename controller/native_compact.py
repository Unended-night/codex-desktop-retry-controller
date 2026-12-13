"""Derive local-compaction budgets and backoff calls, including post-turn."""
import re
import struct

from .native_v4 import mem, only, reg, register_families, safe_ranges


def compact_sites(ins, call_index, data, off):
    import capstone.x86_const as x
    call=ins[call_index]
    pointer,increment,store=ins[call_index-3:call_index]
    gate_start=call_index-6
    state_reload=None
    if ins[call_index-4].mnemonic=='mov':
        state_reload=ins[call_index-4]
        gate_start-=1
    load,compare,exhausted=ins[gate_start:gate_start+3]
    if not (load.mnemonic=='mov' and reg(load.operands[0],x.X86_REG_RCX)
            and mem(load.operands[1]) and load.operands[1].size==8):
        raise ValueError('compaction attempt load')
    state=load.operands[1].mem.base
    attempt=load.operands[1].mem.disp
    pointer_state=state
    if state_reload is not None:
        if not (state_reload.operands[0].type==1 and state_reload.operands[0].size==8
                and mem(state_reload.operands[1],x.X86_REG_RBP) and state_reload.operands[1].size==8
                and state_reload.operands[0].reg!=x.X86_REG_RCX):
            raise ValueError('compaction pointer state reload')
        pointer_state=state_reload.operands[0].reg
    if not (compare.mnemonic=='cmp' and reg(compare.operands[0],x.X86_REG_RCX)
            and mem(compare.operands[1],state) and compare.operands[1].size==8
            and exhausted.mnemonic=='jae' and exhausted.operands[0].type==2
            and pointer.mnemonic=='lea' and pointer.operands[0].type==1
            and mem(pointer.operands[1],pointer_state,attempt)
            and increment.mnemonic=='inc' and reg(increment.operands[0],x.X86_REG_RCX)
            and store.mnemonic=='mov' and mem(store.operands[0],pointer.operands[0].reg,0)
            and reg(store.operands[1],x.X86_REG_RCX)):
        raise ValueError('compaction budget/increment relationship')
    budget=compare.operands[1].mem.disp
    if abs(attempt-budget)<8:
        raise ValueError('overlapping compaction counters')
    n=call_index+1
    while ins[n].mnemonic=='nop':n+=1
    reload,reference,seconds,nanos=ins[n:n+4]
    if not (reload.mnemonic=='mov' and reload.operands[0].type==1
            and mem(reload.operands[1],x.X86_REG_RBP)):
        raise ValueError('compaction state reload')
    resumed=reload.operands[0].reg
    slot=reload.operands[1].mem.disp
    if not (reference.mnemonic=='lea' and reg(reference.operands[0],x.X86_REG_RCX)
            and mem(reference.operands[1],resumed,budget)
            and seconds.mnemonic=='mov' and mem(seconds.operands[0],resumed)
            and reg(seconds.operands[1],x.X86_REG_RAX)
            and nanos.mnemonic=='mov' and mem(nanos.operands[0],resumed,seconds.operands[0].mem.disp+8)
            and reg(nanos.operands[1],x.X86_REG_EDX)):
        raise ValueError('compaction Duration stores')
    # The same saved async state must feed the gate and initialization.
    aliases=register_families()[state]
    source=next((i for i in reversed(ins[:gate_start])
                 if set(aliases).intersection(i.regs_access()[1])),None)
    if not (source and source.mnemonic=='mov' and reg(source.operands[0],state)
            and mem(source.operands[1],x.X86_REG_RBP,slot)):
        raise ValueError('compaction counter state source')
    if state_reload is not None and not mem(state_reload.operands[1],x.X86_REG_RBP,slot):
        raise ValueError('compaction pointer reload disagrees with counter state')
    initial=[]
    for k,i in enumerate(ins[:gate_start]):
        if not (k>=4 and i.mnemonic=='mov' and mem(i.operands[0],x.X86_REG_RCX,budget)
                and reg(i.operands[1],x.X86_REG_RAX)):
            continue
        default,select,state_load=ins[k-3:k]
        zero=ins[k+1]
        if (default.mnemonic=='mov' and reg(default.operands[0],x.X86_REG_EAX)
                and default.operands[1].type==2
                and select.mnemonic=='cmovne' and reg(select.operands[0],x.X86_REG_RAX)
                and reg(select.operands[1],x.X86_REG_RDX)
                and state_load.mnemonic=='mov' and reg(state_load.operands[0],x.X86_REG_RCX)
                and mem(state_load.operands[1],x.X86_REG_RBP,slot)
                and zero.mnemonic=='mov' and mem(zero.operands[0],x.X86_REG_RCX,attempt)
                and zero.operands[1].type==2 and zero.operands[1].imm==0):
            initial.append((default,state_load.address-default.address))
    init,size=only(initial,'compaction budget initialization')
    if size<5 or call.size!=5:
        raise ValueError('compaction patch space')
    if exhausted.operands[0].imm not in {i.address for i in ins}:
        raise ValueError('compaction exhaustion outside function')
    if load.address <= exhausted.operands[0].imm < nanos.address+nanos.size:
        raise ValueError('compaction exhaustion enters retry body')
    safe_ranges(ins,[(init.address,init.address+size),(call.address,call.address+call.size)],data,off)
    return dict(init=off(init.address),init_size=size,call=call.address,call_offset=off(call.address))


def returned_compact_sites(ins, call_index, data, off, classification):
    """Compaction now calls the same native Option<Duration> classifier."""
    import capstone.x86_const as x
    from .native_v4 import duration_branch
    call=ins[call_index]
    increment,store,error_arg,attempt_arg=ins[call_index-4:call_index]
    nonvolatile={x.X86_REG_RBX,x.X86_REG_RSI,x.X86_REG_RDI,
                 x.X86_REG_R12,x.X86_REG_R13,x.X86_REG_R14,x.X86_REG_R15}
    if not (increment.mnemonic=='inc' and increment.operands[0].type==1
            and increment.operands[0].size==8 and increment.operands[0].reg in nonvolatile
            and store.mnemonic=='mov' and mem(store.operands[0]) and store.operands[0].size==8
            and reg(store.operands[1],increment.operands[0].reg)
            and error_arg.mnemonic=='mov' and reg(error_arg.operands[0],x.X86_REG_RCX)
            and error_arg.operands[1].type==1 and error_arg.operands[1].reg in nonvolatile
            and attempt_arg.mnemonic=='mov' and reg(attempt_arg.operands[0],x.X86_REG_RDX)
            and reg(attempt_arg.operands[1],increment.operands[0].reg)):
        raise ValueError('compaction classifier arguments changed')
    counter=increment.operands[0].reg
    state=store.operands[0].mem.base
    attempt=store.operands[0].mem.disp
    error_reg=error_arg.operands[1].reg
    if state not in nonvolatile or len({counter,state,error_reg})!=3:
        raise ValueError('compaction state/error/counter aliases')
    gates=[]
    for k in range(max(0,call_index-20),call_index-5):
        load,compare=ins[k:k+2]
        if (load.mnemonic=='mov' and reg(load.operands[0],counter) and mem(load.operands[1],disp=attempt)
                and compare.mnemonic=='cmp' and reg(compare.operands[0],counter)
                and mem(compare.operands[1],load.operands[1].mem.base) and compare.operands[1].size==8):
            n=k+2
            if ins[n].mnemonic=='mov' and ins[n].operands[0].type==3 and ins[n].operands[0].size==1:
                n+=1  # A flag-neutral async-state byte store.
            jump=ins[n]
            if jump.mnemonic=='jae' and jump.operands[0].type==2:
                gates.append((k,n,compare.operands[1].mem.disp,jump.operands[0].imm))
    gate,branch,budget,exhausted=only(gates,'compaction classifier budget')
    gate_state=ins[gate].operands[1].mem.base
    families=register_families()
    # Native memcpy constructs the exact error passed to the classifier.
    size_index=call_index-7
    if (ins[call_index-6].mnemonic=='mov' and reg(ins[call_index-6].operands[0],x.X86_REG_RDX)):
        size_index-=1
        size,copy_arg,copy_source,copy_call=ins[size_index:call_index-4]
        if not (copy_source.operands[1].type==1 and copy_source.operands[1].size==8):
            raise ValueError('compaction copied error argument changed')
    else:
        size,copy_arg,copy_call=ins[size_index:call_index-4]
    if not (size.mnemonic=='mov' and reg(size.operands[0],x.X86_REG_R8D) and size.operands[1].type==2
            and copy_arg.mnemonic=='mov' and reg(copy_arg.operands[0],x.X86_REG_RCX) and reg(copy_arg.operands[1],error_reg)
            and copy_call.mnemonic=='call' and copy_call.operands[0].type==2):
        raise ValueError('compaction classifier error source changed')
    alias=False
    pointer=None
    for i in ins[branch+1:size_index]:
        if (i.mnemonic=='lea' and reg(i.operands[0],error_reg)
                and mem(i.operands[1],gate_state) and pointer is None):
            pointer=i
            continue
        if (i.mnemonic=='mov' and reg(i.operands[0],state) and reg(i.operands[1],gate_state)
                and i.operands[0].size==i.operands[1].size==8 and gate_state!=state and not alias):
            alias=True
            continue
        if (i.mnemonic!='mov' or not mem(i.operands[0],gate_state) or i.operands[0].size!=1
                or any(i.operands[0].mem.disp<f+8 and f<i.operands[0].mem.disp+1 for f in (attempt,budget))):
            raise ValueError('compaction gate fallthrough changed')
    if pointer is None:
        raise ValueError('compaction classifier error source changed')
    if gate_state!=state and not alias:
        raise ValueError('compaction gate state alias is unproven')
    # The scheduler may restore a nonvolatile frame value between the call and
    # its Option discriminant comparison. Leave that load in place. It must
    # preserve RAX/EDX and the saved error pointer used by our leaf policy.
    policy_index=call_index+1
    while True:
        instruction=ins[policy_index]
        frame_load=(instruction.mnemonic=='mov' and instruction.operands[0].type==1
                    and instruction.operands[0].reg in nonvolatile-{error_reg}
                    and instruction.operands[0].size==8
                    and mem(instruction.operands[1],x.X86_REG_RBP) and instruction.operands[1].size==8)
        if instruction.mnemonic!='nop' and not frame_load:
            break
        policy_index+=1
    branch_view=ins[:call_index+1]+ins[policy_index:]
    none_value,present,absent=duration_branch(branch_view,call_index)
    if classification['none_value']!=none_value:
        raise ValueError('compaction classifier None disagrees with caller')
    addresses={i.address:n for n,i in enumerate(ins)}
    n=addresses[present]
    reload,attempt_ref,budget_ref,seconds,nanos,lsec,lnano,dsec,dnano=ins[n:n+9]
    if not (reload.mnemonic=='mov' and reload.operands[0].type==1 and reload.operands[0].size==8
            and mem(reload.operands[1],x.X86_REG_RBP) and reload.operands[1].size==8):
        raise ValueError('compaction returned state reload')
    resumed=reload.operands[0].reg
    slot=reload.operands[1].mem.disp
    source=next((i for i in reversed(ins[:gate]) if set(families[gate_state]).intersection(i.regs_access()[1])),None)
    if not (source and source.mnemonic=='mov' and reg(source.operands[0],gate_state)
            and mem(source.operands[1],x.X86_REG_RBP,slot)):
        raise ValueError('compaction returned state disagrees')
    for ref,register,field in [(attempt_ref,x.X86_REG_RCX,attempt),(budget_ref,x.X86_REG_R8,budget)]:
        if not (ref.mnemonic=='lea' and reg(ref.operands[0],register) and mem(ref.operands[1],resumed,field)):
            raise ValueError('compaction returned counter references')
    for i,register,load in [(seconds,x.X86_REG_RAX,False),(nanos,x.X86_REG_EDX,False),
                            (lsec,x.X86_REG_RAX,True),(lnano,x.X86_REG_EDX,True),
                            (dsec,x.X86_REG_RAX,False),(dnano,x.X86_REG_EDX,False)]:
        a,b=i.operands if not load else reversed(i.operands)
        if i.mnemonic!='mov' or not mem(a,resumed) or not reg(b,register):
            raise ValueError('compaction returned Duration flow')
    if any(a.operands[index].mem.disp+8!=b.operands[index].mem.disp
           for a,b,index in [(seconds,nanos,0),(lsec,lnano,1),(dsec,dnano,0)]):
        raise ValueError('compaction returned Duration pair')
    if lsec.operands[1].mem.disp!=pointer.operands[1].mem.disp:
        raise ValueError('compaction deadline/error source disagrees')
    fields=[(attempt,8),(budget,8),(seconds.operands[0].mem.disp,12),
            (lsec.operands[1].mem.disp,12),(dsec.operands[0].mem.disp,12)]
    if any(a<b+bs and b<a+size for n,(a,size) in enumerate(fields) for b,bs in fields[n+1:]):
        raise ValueError('overlapping compaction classifier fields')
    initial=[]
    for k,i in enumerate(ins[:gate]):
        if k<3 or not (i.mnemonic=='mov' and mem(i.operands[0],x.X86_REG_RCX,budget) and reg(i.operands[1],x.X86_REG_RAX)):
            continue
        default,select,state_load=ins[k-3:k]
        zero=ins[k+1]
        if (default.mnemonic=='mov' and reg(default.operands[0],x.X86_REG_EAX) and default.operands[1].type==2
                and select.mnemonic=='cmovne' and reg(select.operands[0],x.X86_REG_RAX) and reg(select.operands[1],x.X86_REG_RDX)
                and state_load.mnemonic=='mov' and reg(state_load.operands[0],x.X86_REG_RCX) and mem(state_load.operands[1],x.X86_REG_RBP,slot)
                and zero.mnemonic=='mov' and mem(zero.operands[0],x.X86_REG_RCX,attempt)
                and zero.operands[1].type==2 and zero.operands[1].imm==0):
            initial.append((default,state_load.address-default.address))
    init,init_size=only(initial,'compaction classifier initialization')
    policy=ins[policy_index]
    policy_size=policy.size
    extra={}
    if policy_size<5:
        branch_instruction=ins[addresses[policy.address]+1]
        policy_size=branch_instruction.address+branch_instruction.size-policy.address
        extra=dict(policy_present=present,policy_absent=absent)
    if min(init_size,policy_size,lnano.size)<5 or exhausted not in addresses or ins[gate].address<=exhausted<dnano.address+dnano.size:
        raise ValueError('compaction classifier patch/exit boundary')
    safe_ranges(ins,[(init.address,init.address+init_size),(policy.address,policy.address+policy_size),
                     (lnano.address,lnano.address+lnano.size)],data,off)
    return dict(init=off(init.address),init_size=init_size,call=call.address,
                policy=policy.address,policy_offset=off(policy.address),policy_size=policy_size,**extra,
                deadline=off(lnano.address),deadline_size=lnano.size,error_reload=bytes(error_arg.bytes),
                none_value=none_value,returned_classifier=classification)


def compaction_purpose(ins,data,off):
    prompt=b'Context window exceeded while compacting; removing oldest history item.'
    for i in ins:
        for operand in i.operands:
            if operand.type==3 and i.reg_name(operand.mem.base)=='rip':
                try:
                    target=off(i.address+i.size+operand.mem.disp)
                except ValueError:
                    continue
                if prompt in data[target:target+len(prompt)+8]:
                    return True
    return False


def shared_compaction_sites(data, sampling, function, off, va, reference_candidates):
    """Prove local compaction calls an already checked shared retry loop."""
    entries = {function(off(site['call']))[0][0] for site in sampling}
    pending = [(entry, ()) for entry in sorted(entries)]
    visited, results = set(), {}
    while pending:
        target, path = pending.pop()
        if target in visited:
            continue
        visited.add(target)
        if len(visited) > 64:
            raise ValueError('shared compaction caller graph exceeds supported size')
        for offset, size in reference_candidates(target):
            if size != 5 or data[offset:offset+1] != b'\xe8' or offset+size > len(data):
                continue
            address = va(offset)
            if address+size+struct.unpack_from('<i', data, offset+1)[0] != target:
                continue
            try:
                bounds, body = function(offset)
                call = next(item for item in body if item.address == address)
            except (ValueError, KeyError, IndexError, StopIteration):
                continue
            if call.mnemonic != 'call' or call.operands[0].type != 2 or call.operands[0].imm != target:
                continue
            caller = bounds[0]
            if caller in entries or caller in path or caller == target:
                continue
            if compaction_purpose(body, data, off):
                results[address] = dict(call=address, shared_sampling=(path[0] if path else target),
                                        caller=caller, wrappers=list(path[1:]) + ([target] if path else []))
            elif len(path) < 2 and bounds[1]-bounds[0] <= 4096:
                pending.append((caller, path+(target,)))
    return [results[key] for key in sorted(results)]


def locate_compaction(data,s,function,off,va,reference_candidates=None):
    call=s['call']
    helper=call+5+struct.unpack_from('<i',data,off(call)+1)[0]
    _,body=function(off(helper))
    backoffs={i.operands[0].imm for i in body if i.mnemonic=='call' and i.operands[0].type==2}
    results={}
    # RCX is the attempt argument under Windows x64. The bytes only narrow
    # candidates; the state, counter, Duration and same-helper checks prove it.
    if 'returned_classifier' in s:
        candidates=(at for at,size in reference_candidates(helper) if size==5 and data[at]==0xe8)
        backoffs={helper}
    else:
        candidates=(m.end()-1 for m in re.finditer(rb'\x48\xff\xc1[\x48-\x4f]\x89.{1,6}?\xe8',data,re.S))
    for at in candidates:
        target=va(at)+5+struct.unpack_from('<i',data,at+1)[0]
        if target not in backoffs:
            continue
        try:
            _,ins=function(at)
            n=next(n for n,i in enumerate(ins) if i.address==va(at) and i.mnemonic=='call')
        except (ValueError,KeyError,IndexError,StopIteration):
            continue
        purpose=compaction_purpose(ins,data,off)
        try:
            if 'returned_classifier' in s:
                sites=returned_compact_sites(ins,n,data,off,s['returned_classifier'])
            else:
                sites=compact_sites(ins,n,data,off)
        except (ValueError,KeyError,IndexError,StopIteration) as exc:
            if purpose:
                raise ValueError('unproven local compaction instance: '+str(exc)) from exc
            continue
        # Both compaction implementations have the history-shrinking branch.
        # Its diagnostic is a supplementary scope anchor; counter/state/Duration
        # flow and the shared backoff target above prove the actual patch sites.
        # Rust's formatting representation prefixes this literal with a length.
        if not purpose:
            raise ValueError('unproven compaction request purpose')
        results[sites['call']]=sites
    if not results and reference_candidates is not None and 'returned_classifier' in s:
        shared = shared_compaction_sites(data, s.get('sampling_sites', [s]), function, off, va, reference_candidates)
        if shared:
            return shared
    if not results:
        raise ValueError('no local compaction loop')
    return [results[key] for key in sorted(results)]
