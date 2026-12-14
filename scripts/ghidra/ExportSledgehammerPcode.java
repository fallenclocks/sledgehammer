import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;

/**
 * Bounded Ghidra headless P-Code exporter for Sledgehammer (sledgehammer.structure/2).
 * Extracts SSA P-Code memory access sites, call argument flows, and function prototypes
 * without generating or emitting decompiler C pseudocode.
 */
public class ExportSledgehammerPcode extends GhidraScript {

    private static final String SCHEMA = "sledgehammer.structure/2";
    private static final String PROVIDER = "ghidra.pcode";
    private static final String SIMPLIFY_STYLE = "decompile";

    private static final int DEFAULT_DECOMPILE_TIMEOUT_SECS = 30;
    private static final int MAX_DECOMPILE_TIMEOUT_SECS = 3600;
    private static final long DEFAULT_BATCH_TIMEOUT_SECS = 300L;
    private static final int DEFAULT_MAX_FUNCTIONS = 256;
    private static final int MAX_FUNCTIONS_LIMIT = 50_000;

    private static final int MAX_TRACE_DEPTH = 16;
    private static final int MAX_DEREF_DEPTH = 4;
    private static final int MAX_PHI_ALTERNATIVES = 4;
    private static final int MAX_PHI_BRANCHES = 8;
    private static final int MAX_TRACE_STEPS = 256;
    private static final int MAX_CALL_ARGS = 6;
    private static final int MAX_REASON_LEN = 240;
    private static final int MAX_REQUEST_BYTES = 32 * 1024 * 1024;

    private long imageBase;
    private AddressFactory addressFactory;
    private AddressSpace defaultSpace;
    private Memory memory;
    private int defaultPointerSize;
    private boolean isWin64;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 2) {
            throw new IllegalArgumentException(
                    "Usage: ExportSledgehammerPcode.java <request.json> <output.json>");
        }
        if (currentProgram == null) {
            throw new IllegalStateException("currentProgram is null");
        }

        Path requestPath = Paths.get(args[0]);
        Path outputPath = Paths.get(args[1]);
        ExportRequest request = readRequest(requestPath);

        String programSha256 = currentProgram.getExecutableSHA256();
        if (request.build != null && !request.build.isEmpty()
                && programSha256 != null && !programSha256.isEmpty()
                && !request.build.equalsIgnoreCase(programSha256)) {
            throw new IllegalStateException(
                    "Program SHA-256 does not match request build (expected="
                            + request.build + ", actual=" + programSha256 + ")");
        }

        this.imageBase = currentProgram.getImageBase().getOffset();
        if (request.expectedImageBase != 0L && request.expectedImageBase != this.imageBase) {
            println("ExportSledgehammerPcode: image_base differs from expected_image_base (expected="
                    + Long.toUnsignedString(request.expectedImageBase)
                    + ", actual=" + Long.toUnsignedString(this.imageBase) + ")");
        }
        this.addressFactory = currentProgram.getAddressFactory();
        this.defaultSpace = addressFactory.getDefaultAddressSpace();
        this.memory = currentProgram.getMemory();
        this.defaultPointerSize = Math.max(1, currentProgram.getDefaultPointerSize());
        this.isWin64 = computeIsWin64();

        List<FunctionRecord> records = new ArrayList<>();
        long boundedBatchSecs = Math.min(Math.max(1L, request.batchTimeoutSecs), 86_400L * 365L);
        long batchDeadlineNs = System.nanoTime()
                + TimeUnit.SECONDS.toNanos(boundedBatchSecs);

        DecompInterface decomp = new DecompInterface();
        try {
            DecompileOptions options = new DecompileOptions();
            options.grabFromProgram(currentProgram);
            decomp.setOptions(options);
            decomp.toggleCCode(false);
            decomp.toggleSyntaxTree(true);
            decomp.setSimplificationStyle(SIMPLIFY_STYLE);
            if (!decomp.openProgram(currentProgram)) {
                throw new IllegalStateException(
                        "DecompInterface failed to open program: "
                                + sanitizeReason(decomp.getLastMessage(), "unknown error"));
            }

            for (TargetSpec target : request.targets) {
                if (System.nanoTime() >= batchDeadlineNs) {
                    records.add(FunctionRecord.failed(
                            target.rva, "timeout", "batch deadline exceeded"));
                    continue;
                }
                records.add(processTarget(decomp, target, request.decompileTimeoutSecs, batchDeadlineNs));
            }
        } finally {
            decomp.dispose();
        }

        records.sort((a, b) -> Long.compareUnsigned(a.entryRva, b.entryRva));
        String json = renderOutput(request, records);
        writeAtomicUtf8(outputPath, json);
    }

    private FunctionRecord processTarget(
            DecompInterface decomp,
            TargetSpec target,
            int decompileTimeoutSecs,
            long batchDeadlineNs) {
        if (Long.compareUnsigned(target.rva, 0xFFFFFFFFL) > 0) {
            return FunctionRecord.failed(target.rva, "unmapped", "address not in executable memory");
        }

        long targetVa = imageBase + target.rva;
        if (Long.compareUnsigned(targetVa, imageBase) < 0) {
            return FunctionRecord.failed(target.rva, "unmapped", "address not in executable memory");
        }

        Address entry;
        try {
            entry = defaultSpace.getAddress(targetVa);
        } catch (AddressOutOfBoundsException ex) {
            return FunctionRecord.failed(target.rva, "unmapped", "address not in executable memory");
        }

        MemoryBlock block = entry != null ? memory.getBlock(entry) : null;
        if (entry == null
                || !memory.contains(entry)
                || block == null
                || !block.isLoaded()
                || "EXTERNAL".equalsIgnoreCase(block.getName())
                || !block.isExecute()) {
            return FunctionRecord.failed(target.rva, "unmapped", "address not in executable memory");
        }

        FunctionManager funcMgr = currentProgram.getFunctionManager();
        Function fn = funcMgr.getFunctionAt(entry);
        if (fn == null) {
            fn = createTargetedFunction(funcMgr, entry);
        }
        if (fn == null) {
            return FunctionRecord.failed(target.rva, "unsupported", "could not form function at entry");
        }

        long remainingNs = batchDeadlineNs - System.nanoTime();
        if (remainingNs <= 0L) {
            return FunctionRecord.failed(target.rva, "timeout", "batch deadline exceeded");
        }
        int remainingSecs = (int) Math.min(
                Integer.MAX_VALUE,
                Math.max(1L, (remainingNs + 999_999_999L) / 1_000_000_000L));
        int effectiveTimeoutSecs = Math.max(1, Math.min(decompileTimeoutSecs, remainingSecs));

        DecompileResults res = decomp.decompileFunction(fn, effectiveTimeoutSecs, monitor);
        if (res == null) {
            return FunctionRecord.failed(target.rva, "incomplete", "decompiler returned null");
        }
        if (res.isTimedOut()) {
            String reason = System.nanoTime() >= batchDeadlineNs
                    ? "batch deadline exceeded"
                    : sanitizeReason(res.getErrorMessage(), "decompile timed out");
            return FunctionRecord.failed(target.rva, "timeout", reason);
        }
        HighFunction highFunc = res.getHighFunction();
        if (!res.decompileCompleted() || highFunc == null) {
            String rawMsg = res.getErrorMessage();
            String status = classifyDecompileFailure(res.decompileCompleted(), rawMsg);
            String reason = sanitizeReason(rawMsg, "decompilation did not complete");
            return FunctionRecord.failed(target.rva, status, reason);
        }

        return extractHighFunction(target, highFunc);
    }

    private Function createTargetedFunction(FunctionManager funcMgr, Address entry) {
        int txId = -1;
        Function created = null;
        try {
            txId = currentProgram.startTransaction("Targeted function formation");
            disassemble(entry);
            created = createFunction(entry, null);
            if (created == null) {
                created = funcMgr.getFunctionAt(entry);
            }
        } catch (RuntimeException ex) {
            created = funcMgr.getFunctionAt(entry);
        } finally {
            if (txId >= 0) {
                currentProgram.endTransaction(txId, created != null);
            }
        }
        return created;
    }

    private static String classifyDecompileFailure(boolean completed, String rawMsg) {
        if (completed) {
            return "incomplete";
        }
        if (rawMsg != null) {
            String lower = rawMsg.toLowerCase(Locale.ROOT);
            if (lower.contains("unsupported")
                    || lower.contains("unimplemented")
                    || lower.contains("invalid")
                    || lower.contains("bad instruction")) {
                return "unsupported";
            }
        }
        return "incomplete";
    }

    private FunctionRecord extractHighFunction(TargetSpec target, HighFunction highFunc) {
        Map<SiteKey, SiteRecord> siteMap = new LinkedHashMap<>();
        List<CallRecord> calls = new ArrayList<>();
        boolean mutatesMemory = false;
        List<Varnode> returnValueVarnodes = new ArrayList<>();

        Iterator<PcodeOpAST> ops = highFunc.getPcodeOps();
        while (ops != null && ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op == null) {
                continue;
            }
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) {
                if (op.getNumInputs() < 2) {
                    continue;
                }
                AddressSpace space = resolveSpace(op.getInput(0));
                if (!isValidMemorySpace(space)) {
                    continue;
                }
                Varnode ptrVn = op.getInput(1);
                Varnode valVn = opcode == PcodeOp.LOAD ? op.getOutput() : (op.getNumInputs() >= 3 ? op.getInput(2) : null);
                String access = opcode == PcodeOp.LOAD ? "read" : "write";

                TraceOutcome ptrOutcome = tracePointer(ptrVn, highFunc);
                if (ptrOutcome.isStackOrConstNoiseOnly()) {
                    continue;
                }
                if (opcode == PcodeOp.STORE) {
                    mutatesMemory = true;
                }

                Long siteRva = opRva(op);
                if (siteRva == null) {
                    continue;
                }

                if (ptrOutcome.isUntracedZeroNoise()) {
                    continue;
                }

                Address opAddr = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                int width = valVn != null ? valVn.getSize() : 0;
                String valueKind = classifyValueKind(valVn, null, null, width, defaultPointerSize, opAddr);
                SiteRecord candidate = buildSiteRecord(siteRva.longValue(), access, width, valueKind, ptrOutcome, target.typeHints);
                SiteKey key = new SiteKey(
                        candidate.siteRva,
                        candidate.owner,
                        candidate.derefPath,
                        candidate.offset,
                        candidate.width,
                        candidate.alternatives);
                SiteRecord existing = siteMap.get(key);
                if (existing == null) {
                    siteMap.put(key, candidate);
                } else {
                    existing.mergeWith(candidate);
                }
            } else if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                mutatesMemory = true;
                Long siteRva = opRva(op);
                if (siteRva == null) {
                    continue;
                }
                boolean indirect = (opcode == PcodeOp.CALLIND);
                Long calleeRva = null;
                if (!indirect && op.getNumInputs() >= 1 && op.getInput(0) != null) {
                    calleeRva = toRva(op.getInput(0).getAddress());
                }
                int argCount = Math.min(Math.max(0, op.getNumInputs() - 1), MAX_CALL_ARGS);
                List<ArgFlowRecord> argFlows = new ArrayList<>(argCount);
                for (int i = 0; i < argCount; i++) {
                    Varnode argVn = op.getInput(i + 1);
                    TraceOutcome argOutcome = tracePointer(argVn, highFunc);
                    argFlows.add(ArgFlowRecord.fromTrace(i, argOutcome));
                }
                calls.add(new CallRecord(siteRva.longValue(), calleeRva, indirect, argFlows));
            } else if (opcode == PcodeOp.CALLOTHER) {
                mutatesMemory = true;
            } else if (opcode == PcodeOp.RETURN && op.getNumInputs() >= 2 && op.getInput(1) != null) {
                returnValueVarnodes.add(op.getInput(1));
            }
        }

        List<SiteRecord> sites = coalesceSimdSites(new ArrayList<>(siteMap.values()));
        sites.sort(Comparator.comparingLong((SiteRecord s) -> s.siteRva)
                .thenComparing(s -> s.access)
                .thenComparingLong(s -> s.offset)
                .thenComparingInt(s -> s.width)
                .thenComparing(s -> s.owner.kind)
                .thenComparingInt(s -> s.owner.paramIndex)
                .thenComparingLong(s -> s.owner.globalRva));

        calls.sort(Comparator.comparingLong((CallRecord c) -> c.siteRva)
                .thenComparing(c -> c.indirect)
                .thenComparingLong(c -> c.calleeRva != null ? c.calleeRva.longValue() : -1L));

        SignatureRecord signature = extractSignature(highFunc, returnValueVarnodes, mutatesMemory);
        return FunctionRecord.ok(target.rva, sites, calls, signature);
    }

    private SignatureRecord extractSignature(
            HighFunction highFunc,
            List<Varnode> returnValueVarnodes,
            boolean mutatesMemory) {
        FunctionPrototype proto = highFunc.getFunctionPrototype();
        if (proto == null) {
            return new SignatureRecord("unknown", 0, Collections.emptyList(), "unknown", 0, "unknown", mutatesMemory);
        }

        String cc = proto.getModelName();
        if (cc == null || cc.isEmpty()) {
            cc = "unknown";
        }

        int paramCount = Math.max(0, proto.getNumParams());
        List<ParamRecord> params = new ArrayList<>(paramCount);
        for (int i = 0; i < paramCount; i++) {
            HighSymbol paramSym = proto.getParam(i);
            VariableStorage vs = paramSym != null ? paramSym.getStorage() : null;
            DataType dt = paramSym != null ? paramSym.getDataType() : null;
            HighVariable hv = paramSym != null ? paramSym.getHighVariable() : null;
            Varnode repVn = hv != null ? hv.getRepresentative() : null;

            String storageStr = formatStorage(vs);
            int size = (vs != null && !vs.isVoidStorage())
                    ? vs.size()
                    : (dt != null && dt.getLength() > 0 ? dt.getLength() : 0);
            String kind = classifyValueKind(repVn, dt, vs, size, defaultPointerSize, null);
            params.add(new ParamRecord(i, storageStr, size, kind));
        }

        VariableStorage retStorage = proto.getReturnStorage();
        DataType retType = proto.getReturnType();
        String retStorageStr = formatStorage(retStorage);
        int retSize = 0;
        if (retStorage != null && !retStorage.isVoidStorage()) {
            retSize = retStorage.size();
        } else if (retType != null && retType.getLength() > 0) {
            retSize = retType.getLength();
        }

        String retKind = "unknown";
        if (retStorage == null || !retStorage.isVoidStorage()) {
            retKind = classifyValueKind(null, retType, retStorage, retSize, defaultPointerSize, null);
            if (("int".equals(retKind) || "unknown".equals(retKind)) && !returnValueVarnodes.isEmpty()) {
                String inferred = inferCommonReturnKind(returnValueVarnodes, retType, retStorage, retSize);
                if (inferred != null) {
                    retKind = inferred;
                }
            }
        }

        return new SignatureRecord(cc, paramCount, params, retStorageStr, retSize, retKind, mutatesMemory);
    }

    private String inferCommonReturnKind(
            List<Varnode> returnVarnodes,
            DataType retType,
            VariableStorage retStorage,
            int retSize) {
        String common = null;
        for (Varnode vn : returnVarnodes) {
            int w = retSize > 0 ? retSize : (vn != null ? vn.getSize() : 0);
            String k = classifyValueKind(vn, retType, retStorage, w, defaultPointerSize, null);
            if ("unknown".equals(k)) {
                return null;
            }
            if (common == null) {
                common = k;
            } else if (!common.equals(k)) {
                return null;
            }
        }
        return common;
    }

    private static String formatStorage(VariableStorage vs) {
        if (vs == null) {
            return "unknown";
        }
        if (vs.isVoidStorage()) {
            return "void";
        }
        if (vs.isRegisterStorage()) {
            Register reg = vs.getRegister();
            if (reg != null && reg.getName() != null && !reg.getName().isEmpty()) {
                return reg.getName();
            }
        }
        String text = vs.toString();
        return (text != null && !text.isEmpty()) ? text : "unknown";
    }

    private AddressSpace resolveSpace(Varnode spaceVn) {
        if (spaceVn == null || !spaceVn.isConstant()) {
            return null;
        }
        int spaceId = (int) spaceVn.getOffset();
        return addressFactory.getAddressSpace(spaceId);
    }

    private static boolean isValidMemorySpace(AddressSpace space) {
        if (space == null) {
            return false;
        }
        return space.isMemorySpace()
                && !space.isStackSpace()
                && !space.isRegisterSpace()
                && !space.isUniqueSpace()
                && !space.isConstantSpace()
                && !space.isExternalSpace();
    }

    private Long opRva(PcodeOp op) {
        if (op == null) {
            return null;
        }
        SequenceNumber seq = op.getSeqnum();
        if (seq == null) {
            return null;
        }
        return toRva(seq.getTarget());
    }

    private Long toRva(Address addr) {
        if (addr == null) {
            return null;
        }
        if (!addr.isMemoryAddress()
                || addr.isStackAddress()
                || addr.isRegisterAddress()
                || addr.isExternalAddress()
                || addr.isConstantAddress()
                || addr.isUniqueAddress()
                || addr.isVariableAddress()) {
            return null;
        }
        if (!memory.contains(addr)) {
            return null;
        }
        if (!defaultSpace.equals(addr.getAddressSpace())) {
            return null;
        }
        MemoryBlock block = memory.getBlock(addr);
        if (block == null || !block.isLoaded() || "EXTERNAL".equalsIgnoreCase(block.getName())) {
            return null;
        }
        long offset = addr.getOffset();
        long diff = offset - imageBase;
        if (Long.compareUnsigned(offset, imageBase) < 0
                || Long.compareUnsigned(diff, 0xFFFFFFFFL) > 0) {
            return null;
        }
        return Long.valueOf(diff);
    }

    private Long toGlobalDataRva(long va) {
        if (va == 0L) {
            return null;
        }
        Address addr;
        try {
            addr = defaultSpace.getAddress(va);
        } catch (AddressOutOfBoundsException ex) {
            return null;
        }
        return toGlobalDataRva(addr);
    }

    private Long toGlobalDataRva(Address addr) {
        Long rva = toRva(addr);
        if (rva == null) {
            return null;
        }
        MemoryBlock block = memory.getBlock(addr);
        if (block == null
                || !block.isLoaded()
                || "EXTERNAL".equalsIgnoreCase(block.getName())
                || block.isExecute()) {
            return null;
        }
        return rva;
    }

    private TraceOutcome tracePointer(Varnode vn, HighFunction highFunc) {
        Set<Varnode> activeVisiting = new HashSet<>();
        TraceBudget budget = new TraceBudget();
        TraceState state = traceVarnode(vn, highFunc, 0, activeVisiting, budget);
        return TraceOutcome.fromState(state);
    }

    private TraceState traceVarnode(
            Varnode vn,
            HighFunction highFunc,
            int depth,
            Set<Varnode> activeVisiting,
            TraceBudget budget) {
        if (vn == null) {
            return TraceState.single(Resolution.unknown());
        }
        if (depth > MAX_TRACE_DEPTH || budget.steps >= MAX_TRACE_STEPS) {
            TraceState s = TraceState.single(Resolution.unknown());
            s.limitations.add("depth_limit");
            return s;
        }
        budget.steps++;

        if (activeVisiting.contains(vn)) {
            return TraceState.single(Resolution.cycle());
        }

        if (vn.isConstant()) {
            Long globalRva = toGlobalDataRva(vn.getOffset());
            if (globalRva != null) {
                return TraceState.single(Resolution.global(globalRva.longValue()));
            }
            return TraceState.single(Resolution.constant());
        }

        Address vnAddr = vn.getAddress();
        if (vn.isAddress()) {
            Long globalRva = toGlobalDataRva(vnAddr);
            if (globalRva != null) {
                return TraceState.single(Resolution.global(globalRva.longValue()));
            }
            return TraceState.single(Resolution.constant());
        }

        PcodeOp def = vn.getDef();
        if (def == null) {
            return resolveRootVarnode(vn, highFunc);
        }

        activeVisiting.add(vn);
        try {
            TraceState result = traceDef(def, highFunc, depth + 1, activeVisiting, budget);
            if (result.isSingleUnknown()) {
                Integer paramSlot = resolveHighParamSlot(vn);
                if (paramSlot != null) {
                    TraceState paramState = TraceState.single(Resolution.param(paramSlot.intValue()));
                    paramState.limitations.addAll(result.limitations);
                    return paramState;
                }
            }
            return result;
        } finally {
            activeVisiting.remove(vn);
        }
    }

    private TraceState traceDef(
            PcodeOp def,
            HighFunction highFunc,
            int nextDepth,
            Set<Varnode> activeVisiting,
            TraceBudget budget) {
        int opcode = def.getOpcode();
        switch (opcode) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT: {
                if (def.getNumInputs() < 1) {
                    return TraceState.single(Resolution.unknown());
                }
                return traceVarnode(def.getInput(0), highFunc, nextDepth, activeVisiting, budget);
            }
            case PcodeOp.SUBPIECE: {
                if (def.getNumInputs() < 2) {
                    return TraceState.single(Resolution.unknown());
                }
                Varnode offVn = def.getInput(1);
                if (offVn != null && offVn.isConstant() && offVn.getOffset() == 0L) {
                    return traceVarnode(def.getInput(0), highFunc, nextDepth, activeVisiting, budget);
                }
                return TraceState.single(Resolution.unknown());
            }
            case PcodeOp.INT_ADD: {
                if (def.getNumInputs() < 2) {
                    return TraceState.single(Resolution.unknown());
                }
                Varnode in0 = def.getInput(0);
                Varnode in1 = def.getInput(1);
                if (in1 != null && in1.isConstant()) {
                    return traceConstAdd(in0, in1, highFunc, nextDepth, activeVisiting, budget);
                }
                if (in0 != null && in0.isConstant()) {
                    return traceConstAdd(in1, in0, highFunc, nextDepth, activeVisiting, budget);
                }
                return traceIndexedAdd(in0, in1, highFunc, nextDepth, activeVisiting, budget);
            }
            case PcodeOp.INT_SUB: {
                if (def.getNumInputs() < 2) {
                    return TraceState.single(Resolution.unknown());
                }
                Varnode in0 = def.getInput(0);
                Varnode in1 = def.getInput(1);
                TraceState base = traceVarnode(in0, highFunc, nextDepth, activeVisiting, budget);
                if (in1 != null && in1.isConstant()) {
                    base.addOffset(-signedConstant(in1));
                } else {
                    base.markIndexed();
                }
                return base;
            }
            case PcodeOp.PTRSUB: {
                if (def.getNumInputs() < 2) {
                    return TraceState.single(Resolution.unknown());
                }
                Varnode in0 = def.getInput(0);
                Varnode in1 = def.getInput(1);
                if (in1 != null && in1.getAddress() != null && in1.getAddress().isStackAddress()) {
                    return TraceState.single(Resolution.stackRoot());
                }
                if (in0 != null && in0.isConstant() && in0.getOffset() == 0L && in1 != null && in1.isConstant()) {
                    Long globalRva = toGlobalDataRva(in1.getOffset());
                    if (globalRva != null) {
                        return TraceState.single(Resolution.global(globalRva.longValue()));
                    }
                    return TraceState.single(Resolution.constant());
                }
                TraceState base = traceVarnode(in0, highFunc, nextDepth, activeVisiting, budget);
                if (in1 != null && in1.isConstant()) {
                    base.addOffset(signedConstant(in1));
                } else {
                    base.markIndexed();
                }
                return base;
            }
            case PcodeOp.PTRADD: {
                if (def.getNumInputs() < 3) {
                    return TraceState.single(Resolution.unknown());
                }
                Varnode baseVn = def.getInput(0);
                Varnode indexVn = def.getInput(1);
                Varnode elemVn = def.getInput(2);
                TraceState base = traceVarnode(baseVn, highFunc, nextDepth, activeVisiting, budget);
                if (indexVn != null && indexVn.isConstant() && elemVn != null && elemVn.isConstant()) {
                    base.addOffset(signedConstant(indexVn) * signedConstant(elemVn));
                } else {
                    base.markIndexed();
                }
                return base;
            }
            case PcodeOp.LOAD: {
                if (def.getNumInputs() < 2) {
                    return TraceState.single(Resolution.unknown());
                }
                AddressSpace loadSpace = resolveSpace(def.getInput(0));
                if (!isValidMemorySpace(loadSpace)) {
                    return TraceState.single(Resolution.unknown());
                }
                TraceState inner = traceVarnode(def.getInput(1), highFunc, nextDepth, activeVisiting, budget);
                inner.applyDeref();
                return inner;
            }
            case PcodeOp.MULTIEQUAL: {
                TraceState merged = new TraceState();
                boolean sawCycle = false;
                for (int i = 0; i < def.getNumInputs(); i++) {
                    TraceState branch = traceVarnode(
                            def.getInput(i), highFunc, nextDepth, activeVisiting, budget);
                    merged.limitations.addAll(branch.limitations);
                    for (Resolution res : branch.paths) {
                        if (res.kind == RootKind.CYCLE) {
                            sawCycle = true;
                        } else {
                            merged.addPath(res);
                        }
                    }
                }
                if (merged.paths.isEmpty()) {
                    merged.addPath(sawCycle ? Resolution.cycle() : Resolution.unknown());
                } else if (sawCycle) {
                    merged.limitations.add("phi_alternatives");
                    merged.markIndexed();
                }
                return merged;
            }
            default:
                return TraceState.single(Resolution.unknown());
        }
    }

    private TraceState traceConstAdd(
            Varnode exprVn,
            Varnode constVn,
            HighFunction highFunc,
            int nextDepth,
            Set<Varnode> activeVisiting,
            TraceBudget budget) {
        TraceState otherState = traceVarnode(exprVn, highFunc, nextDepth, activeVisiting, budget);
        if (!otherState.hasConcretePointerBase() && !otherState.isAllStackOrConst()) {
            Long globalRva = toGlobalDataRva(constVn.getOffset());
            if (globalRva != null) {
                TraceState globalState = TraceState.single(Resolution.global(globalRva.longValue()));
                globalState.markIndexed();
                return globalState;
            }
        }
        otherState.addOffset(signedConstant(constVn));
        return otherState;
    }

    private TraceState traceIndexedAdd(
            Varnode in0,
            Varnode in1,
            HighFunction highFunc,
            int nextDepth,
            Set<Varnode> activeVisiting,
            TraceBudget budget) {
        boolean leftScaled = isIndexScaling(in0);
        boolean rightScaled = isIndexScaling(in1);

        if (leftScaled && !rightScaled) {
            TraceState s = traceVarnode(in1, highFunc, nextDepth, activeVisiting, budget);
            s.markIndexed();
            return s;
        }
        if (rightScaled && !leftScaled) {
            TraceState s = traceVarnode(in0, highFunc, nextDepth, activeVisiting, budget);
            s.markIndexed();
            return s;
        }

        TraceState left = traceVarnode(in0, highFunc, nextDepth, activeVisiting, budget);
        if (left.hasConcretePointerBase()) {
            left.markIndexed();
            return left;
        }
        TraceState right = traceVarnode(in1, highFunc, nextDepth, activeVisiting, budget);
        if (right.hasConcretePointerBase()) {
            right.markIndexed();
            return right;
        }
        if (left.isAllStackOrConst()) {
            left.markIndexed();
            return left;
        }
        right.markIndexed();
        return right;
    }

    private static boolean isIndexScaling(Varnode vn) {
        if (vn == null) {
            return false;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        int op = def.getOpcode();
        if (op == PcodeOp.INT_MULT || op == PcodeOp.INT_LEFT) {
            return true;
        }
        if (op == PcodeOp.INT_ZEXT || op == PcodeOp.INT_SEXT || op == PcodeOp.CAST) {
            if (def.getNumInputs() >= 1 && def.getInput(0) != null) {
                PcodeOp inner = def.getInput(0).getDef();
                return inner != null && (inner.getOpcode() == PcodeOp.INT_MULT
                        || inner.getOpcode() == PcodeOp.INT_LEFT);
            }
        }
        return false;
    }

    private TraceState resolveRootVarnode(Varnode vn, HighFunction highFunc) {
        Integer paramSlot = resolveHighParamSlot(vn);
        if (paramSlot != null) {
            return TraceState.single(Resolution.param(paramSlot.intValue()));
        }

        Address vnAddr = vn.getAddress();
        if (vnAddr != null && vnAddr.isStackAddress()) {
            Integer stackProtoSlot = matchPrototypeAddressParam(vnAddr, highFunc);
            if (stackProtoSlot != null) {
                return TraceState.single(Resolution.param(stackProtoSlot.intValue()));
            }
            return TraceState.single(Resolution.stackRoot());
        }

        if (vn.isRegister()) {
            Register reg = currentProgram.getRegister(vn);
            if (reg != null) {
                if (isStackOrSegmentRegister(reg)) {
                    return TraceState.single(Resolution.stackRoot());
                }
                if (vn.isInput()) {
                    Integer protoSlot = matchPrototypeRegisterParam(vn, reg, highFunc);
                    if (protoSlot != null) {
                        return TraceState.single(Resolution.param(protoSlot.intValue()));
                    }
                    if (isWin64) {
                        Integer abiSlot = mapWin64EntryParamRegister(reg, vn.getSize());
                        if (abiSlot != null) {
                            return TraceState.single(Resolution.param(abiSlot.intValue()));
                        }
                    }
                }
            }
        }
        return TraceState.single(Resolution.unknown());
    }

    private static Integer resolveHighParamSlot(Varnode vn) {
        if (vn == null) {
            return null;
        }
        HighVariable hv = vn.getHigh();
        if (hv instanceof HighParam) {
            int slot = ((HighParam) hv).getSlot();
            if (slot >= 0) {
                return Integer.valueOf(slot);
            }
        }
        if (hv != null) {
            HighSymbol sym = hv.getSymbol();
            if (sym != null && sym.isParameter()) {
                int idx = sym.getCategoryIndex();
                if (idx >= 0) {
                    return Integer.valueOf(idx);
                }
            }
        }
        return null;
    }

    private static Integer matchPrototypeRegisterParam(Varnode vn, Register reg, HighFunction highFunc) {
        if (highFunc == null) {
            return null;
        }
        FunctionPrototype proto = highFunc.getFunctionPrototype();
        if (proto == null) {
            return null;
        }
        Register baseReg = reg.getBaseRegister();
        int count = proto.getNumParams();
        for (int i = 0; i < count; i++) {
            HighSymbol sym = proto.getParam(i);
            if (sym == null) {
                continue;
            }
            VariableStorage vs = sym.getStorage();
            if (vs == null || vs.isVoidStorage()) {
                continue;
            }
            if (vs.isRegisterStorage()) {
                Register pReg = vs.getRegister();
                if (pReg != null) {
                    if (pReg.equals(reg) || (baseReg != null && pReg.getBaseRegister() != null
                            && pReg.getBaseRegister().equals(baseReg) && vn.getSize() >= 4)) {
                        return Integer.valueOf(i);
                    }
                }
            }
            if (vs.getMinAddress() != null && vn.getAddress() != null
                    && vs.getMinAddress().equals(vn.getAddress())) {
                return Integer.valueOf(i);
            }
        }
        return null;
    }

    private static Integer matchPrototypeAddressParam(Address addr, HighFunction highFunc) {
        if (highFunc == null || addr == null) {
            return null;
        }
        FunctionPrototype proto = highFunc.getFunctionPrototype();
        if (proto == null) {
            return null;
        }
        int count = proto.getNumParams();
        for (int i = 0; i < count; i++) {
            HighSymbol sym = proto.getParam(i);
            if (sym == null) {
                continue;
            }
            VariableStorage vs = sym.getStorage();
            if (vs != null && !vs.isVoidStorage() && addr.equals(vs.getMinAddress())) {
                return Integer.valueOf(i);
            }
        }
        return null;
    }

    private boolean computeIsWin64() {
        Language lang = currentProgram.getLanguage();
        if (lang == null) {
            return false;
        }
        LanguageDescription langDesc = lang.getLanguageDescription();
        String proc = lang.getProcessor() != null
                ? lang.getProcessor().toString().toLowerCase(Locale.ROOT)
                : "";
        int bits = langDesc != null ? langDesc.getSize() : defaultPointerSize * 8;
        if (!proc.contains("x86") || bits != 64) {
            return false;
        }
        CompilerSpec cs = currentProgram.getCompilerSpec();
        String csId = (cs != null && cs.getCompilerSpecID() != null)
                ? cs.getCompilerSpecID().getIdAsString().toLowerCase(Locale.ROOT)
                : "";
        String csName = (cs != null && cs.getCompilerSpecDescription() != null
                && cs.getCompilerSpecDescription().getCompilerSpecName() != null)
                ? cs.getCompilerSpecDescription().getCompilerSpecName().toLowerCase(Locale.ROOT)
                : "";
        String exeFmt = currentProgram.getExecutableFormat() != null
                ? currentProgram.getExecutableFormat().toLowerCase(Locale.ROOT)
                : "";
        return csId.contains("windows")
                || csName.contains("windows")
                || csName.contains("visual studio")
                || exeFmt.contains("portable executable")
                || exeFmt.contains("pe");
    }

    private static boolean isStackOrSegmentRegister(Register reg) {
        if (reg == null) {
            return false;
        }
        String name = reg.getName().toUpperCase(Locale.ROOT);
        Register base = reg.getBaseRegister();
        String baseName = base != null ? base.getName().toUpperCase(Locale.ROOT) : name;
        return isStackOrSegName(name) || isStackOrSegName(baseName);
    }

    private static boolean isStackOrSegName(String name) {
        return "RSP".equals(name)
                || "ESP".equals(name)
                || "SP".equals(name)
                || "SPL".equals(name)
                || "RBP".equals(name)
                || "EBP".equals(name)
                || "BP".equals(name)
                || "BPL".equals(name)
                || "FS".equals(name)
                || "GS".equals(name)
                || "FS_OFFSET".equals(name)
                || "GS_OFFSET".equals(name);
    }

    private static Integer mapWin64EntryParamRegister(Register reg, int varnodeSize) {
        if (reg == null) {
            return null;
        }
        String name = reg.getName().toUpperCase(Locale.ROOT);
        switch (name) {
            case "RCX":
            case "ECX":
            case "CX":
            case "CL":
            case "XMM0":
            case "YMM0":
            case "ZMM0":
                return Integer.valueOf(0);
            case "RDX":
            case "EDX":
            case "DX":
            case "DL":
            case "XMM1":
            case "YMM1":
            case "ZMM1":
                return Integer.valueOf(1);
            case "R8":
            case "R8D":
            case "R8W":
            case "R8B":
            case "XMM2":
            case "YMM2":
            case "ZMM2":
                return Integer.valueOf(2);
            case "R9":
            case "R9D":
            case "R9W":
            case "R9B":
            case "XMM3":
            case "YMM3":
            case "ZMM3":
                return Integer.valueOf(3);
            default:
                break;
        }
        if (varnodeSize >= 4 && reg.getBaseRegister() != null) {
            String baseName = reg.getBaseRegister().getName().toUpperCase(Locale.ROOT);
            switch (baseName) {
                case "RCX":
                case "XMM0":
                case "YMM0":
                case "ZMM0":
                    return Integer.valueOf(0);
                case "RDX":
                case "XMM1":
                case "YMM1":
                case "ZMM1":
                    return Integer.valueOf(1);
                case "R8":
                case "XMM2":
                case "YMM2":
                case "ZMM2":
                    return Integer.valueOf(2);
                case "R9":
                case "XMM3":
                case "YMM3":
                case "ZMM3":
                    return Integer.valueOf(3);
                default:
                    break;
            }
        }
        return null;
    }

    private static long signedConstant(Varnode vn) {
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        if (bits > 0 && bits < 64) {
            long shift = 64 - bits;
            return (raw << shift) >> shift;
        }
        return raw;
    }

    private String classifyValueKind(
            Varnode vn,
            DataType explicitType,
            VariableStorage storage,
            int width,
            int ptrSize,
            Address insnAddr) {
        DataType dt = explicitType;
        if (dt == null && vn != null && vn.getHigh() != null) {
            dt = vn.getHigh().getDataType();
        }
        while (dt instanceof TypeDef) {
            dt = ((TypeDef) dt).getBaseDataType();
        }
        if (dt instanceof Pointer) {
            return "pointer";
        }
        if (vn != null && !vn.isConstant()
                && (width == 1 || width == 2 || width == 4 || width == 8)
                && isIntConversionVarnode(vn)) {
            return "int";
        }
        if (dt instanceof AbstractFloatDataType) {
            return width >= 16 ? "vector" : "float";
        }

        if (storage != null && storage.isRegisterStorage()) {
            Register sReg = storage.getRegister();
            if (isFloatVectorRegister(sReg)) {
                return width >= 16 ? "vector" : "float";
            }
        }

        if (vn != null && !vn.isConstant()) {
            if (vn.isRegister()) {
                Register vReg = currentProgram.getRegister(vn);
                if (isFloatVectorRegister(vReg)) {
                    return width >= 16 ? "vector" : "float";
                }
            }
            if (isFloatVarnode(vn)) {
                return width >= 16 ? "vector" : "float";
            }
            if (width == ptrSize && isPointerVarnode(vn, ptrSize)) {
                return "pointer";
            }
        }

        if (insnAddr != null && (width == 4 || width == 8) && isScalarFloatInstruction(insnAddr, width)) {
            return "float";
        }

        if (width >= 16) {
            return "vector";
        }
        if (width == 1 || width == 2 || width == 4 || width == 8) {
            return "int";
        }
        return "unknown";
    }

    private static boolean isIntConversionVarnode(Varnode vn) {
        Varnode back = vn;
        for (int i = 0; i < 3 && back != null; i++) {
            PcodeOp def = back.getDef();
            if (def == null) {
                break;
            }
            int op = def.getOpcode();
            if (op == PcodeOp.FLOAT_TRUNC) {
                return true;
            }
            if ((op == PcodeOp.COPY || op == PcodeOp.CAST
                    || op == PcodeOp.INT_ZEXT || op == PcodeOp.INT_SEXT
                    || op == PcodeOp.SUBPIECE) && def.getNumInputs() >= 1) {
                back = def.getInput(0);
            } else {
                break;
            }
        }

        Set<Varnode> visited = new HashSet<>();
        Deque<Varnode> queue = new ArrayDeque<>();
        Deque<Integer> depths = new ArrayDeque<>();
        queue.add(vn);
        depths.add(Integer.valueOf(0));
        visited.add(vn);

        while (!queue.isEmpty()) {
            Varnode cur = queue.removeFirst();
            int depth = depths.removeFirst().intValue();
            Iterator<PcodeOp> desc = cur.getDescendants();
            while (desc != null && desc.hasNext()) {
                PcodeOp use = desc.next();
                if (use == null) {
                    continue;
                }
                int op = use.getOpcode();
                if (op == PcodeOp.FLOAT_INT2FLOAT && use.getNumInputs() >= 1 && use.getInput(0) == cur) {
                    return true;
                }
                if (depth < 3 && (op == PcodeOp.COPY || op == PcodeOp.CAST
                        || op == PcodeOp.INT_ZEXT || op == PcodeOp.INT_SEXT
                        || op == PcodeOp.SUBPIECE || op == PcodeOp.MULTIEQUAL)) {
                    Varnode out = use.getOutput();
                    if (out != null && visited.add(out)) {
                        queue.add(out);
                        depths.add(Integer.valueOf(depth + 1));
                    }
                }
            }
        }
        return false;
    }

    private boolean isScalarFloatInstruction(Address insnAddr, int width) {
        Instruction insn = currentProgram.getListing().getInstructionAt(insnAddr);
        if (insn == null) {
            return false;
        }
        String mnemonic = insn.getMnemonicString();
        if (mnemonic == null || mnemonic.isEmpty()) {
            return false;
        }
        String m = mnemonic.toUpperCase(Locale.ROOT);
        if (width == 4 && isScalarSingleFloatMnemonic(m)) {
            return true;
        }
        if (width == 8 && isScalarDoubleFloatMnemonic(m)) {
            if ("MOVSD".equals(m) || "CMPSD".equals(m)) {
                return hasFloatVectorOperand(insn);
            }
            return true;
        }
        return false;
    }

    private static boolean hasFloatVectorOperand(Instruction insn) {
        Object[] inputs = insn.getInputObjects();
        if (inputs != null) {
            for (Object obj : inputs) {
                if (obj instanceof Register && isFloatVectorRegister((Register) obj)) {
                    return true;
                }
            }
        }
        Object[] outputs = insn.getResultObjects();
        if (outputs != null) {
            for (Object obj : outputs) {
                if (obj instanceof Register && isFloatVectorRegister((Register) obj)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isScalarSingleFloatMnemonic(String m) {
        switch (m) {
            case "MOVSS":
            case "VMOVSS":
            case "ADDSS":
            case "VADDSS":
            case "SUBSS":
            case "VSUBSS":
            case "MULSS":
            case "VMULSS":
            case "DIVSS":
            case "VDIVSS":
            case "MINSS":
            case "VMINSS":
            case "MAXSS":
            case "VMAXSS":
            case "SQRTSS":
            case "VSQRTSS":
            case "COMISS":
            case "VCOMISS":
            case "UCOMISS":
            case "VUCOMISS":
            case "CMPSS":
            case "VCMPSS":
            case "CVTSS2SD":
            case "VCVTSS2SD":
            case "CVTSS2SI":
            case "VCVTSS2SI":
            case "CVTTSS2SI":
            case "VCVTTSS2SI":
            case "ROUNDSS":
            case "VROUNDSS":
                return true;
            default:
                return false;
        }
    }

    private static boolean isScalarDoubleFloatMnemonic(String m) {
        switch (m) {
            case "MOVSD":
            case "VMOVSD":
            case "ADDSD":
            case "VADDSD":
            case "SUBSD":
            case "VSUBSD":
            case "MULSD":
            case "VMULSD":
            case "DIVSD":
            case "VDIVSD":
            case "MINSD":
            case "VMINSD":
            case "MAXSD":
            case "VMAXSD":
            case "SQRTSD":
            case "VSQRTSD":
            case "COMISD":
            case "VCOMISD":
            case "UCOMISD":
            case "VUCOMISD":
            case "CMPSD":
            case "VCMPSD":
            case "CVTSD2SS":
            case "VCVTSD2SS":
            case "CVTSD2SI":
            case "VCVTSD2SI":
            case "CVTTSD2SI":
            case "VCVTTSD2SI":
            case "ROUNDSD":
            case "VROUNDSD":
                return true;
            default:
                return false;
        }
    }

    private static boolean isFloatVectorRegister(Register reg) {
        if (reg == null) {
            return false;
        }
        String name = reg.getName().toUpperCase(Locale.ROOT);
        Register base = reg.getBaseRegister();
        String baseName = base != null ? base.getName().toUpperCase(Locale.ROOT) : name;
        return name.startsWith("XMM")
                || name.startsWith("YMM")
                || name.startsWith("ZMM")
                || baseName.startsWith("XMM")
                || baseName.startsWith("YMM")
                || baseName.startsWith("ZMM")
                || name.startsWith("ST");
    }

    private boolean isFloatVarnode(Varnode vn) {
        PcodeOp def = vn.getDef();
        if (def != null && isFloatOutputOp(def.getOpcode())) {
            return true;
        }
        Set<Varnode> visited = new HashSet<>();
        Deque<Varnode> queue = new ArrayDeque<>();
        Deque<Integer> depths = new ArrayDeque<>();
        queue.add(vn);
        depths.add(Integer.valueOf(0));
        visited.add(vn);

        while (!queue.isEmpty()) {
            Varnode cur = queue.removeFirst();
            int depth = depths.removeFirst().intValue();
            Iterator<PcodeOp> desc = cur.getDescendants();
            while (desc != null && desc.hasNext()) {
                PcodeOp use = desc.next();
                if (use == null) {
                    continue;
                }
                int op = use.getOpcode();
                if (isFloatInputOp(op)) {
                    return true;
                }
                if (op == PcodeOp.CALL && isFloatCallArg(use, cur)) {
                    return true;
                }
                if (depth < 3 && (op == PcodeOp.COPY
                        || op == PcodeOp.CAST
                        || op == PcodeOp.PIECE
                        || op == PcodeOp.SUBPIECE
                        || op == PcodeOp.MULTIEQUAL)) {
                    Varnode out = use.getOutput();
                    if (out != null) {
                        if (out.isRegister() && isFloatVectorRegister(currentProgram.getRegister(out))) {
                            return true;
                        }
                        if (visited.add(out)) {
                            queue.add(out);
                            depths.add(Integer.valueOf(depth + 1));
                        }
                    }
                }
            }
        }
        return false;
    }

    private boolean isFloatCallArg(PcodeOp callOp, Varnode argVn) {
        if (callOp.getOpcode() == PcodeOp.CALL
                && callOp.getNumInputs() >= 2
                && callOp.getInput(0) != null
                && callOp.getInput(0).getAddress() != null) {
            Function callee = currentProgram.getFunctionManager().getFunctionAt(callOp.getInput(0).getAddress());
            if (callee != null) {
                int paramCount = callee.getParameterCount();
                for (int i = 1; i < callOp.getNumInputs(); i++) {
                    if (callOp.getInput(i) == argVn) {
                        int paramIdx = i - 1;
                        if (paramIdx >= 0 && paramIdx < paramCount) {
                            Parameter p = callee.getParameter(paramIdx);
                            if (p != null) {
                                DataType pdt = p.getDataType();
                                while (pdt instanceof TypeDef) {
                                    pdt = ((TypeDef) pdt).getBaseDataType();
                                }
                                if (pdt instanceof AbstractFloatDataType) {
                                    return true;
                                }
                                VariableStorage pvs = p.getVariableStorage();
                                if (pvs != null && pvs.isRegisterStorage()
                                        && isFloatVectorRegister(pvs.getRegister())) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean isFloatOutputOp(int opcode) {
        switch (opcode) {
            case PcodeOp.FLOAT_ADD:
            case PcodeOp.FLOAT_SUB:
            case PcodeOp.FLOAT_MULT:
            case PcodeOp.FLOAT_DIV:
            case PcodeOp.FLOAT_INT2FLOAT:
            case PcodeOp.FLOAT_FLOAT2FLOAT:
            case PcodeOp.FLOAT_NEG:
            case PcodeOp.FLOAT_ABS:
            case PcodeOp.FLOAT_SQRT:
            case PcodeOp.FLOAT_CEIL:
            case PcodeOp.FLOAT_FLOOR:
            case PcodeOp.FLOAT_ROUND:
                return true;
            default:
                return false;
        }
    }

    private static boolean isFloatInputOp(int opcode) {
        switch (opcode) {
            case PcodeOp.FLOAT_ADD:
            case PcodeOp.FLOAT_SUB:
            case PcodeOp.FLOAT_MULT:
            case PcodeOp.FLOAT_DIV:
            case PcodeOp.FLOAT_FLOAT2FLOAT:
            case PcodeOp.FLOAT_LESS:
            case PcodeOp.FLOAT_LESSEQUAL:
            case PcodeOp.FLOAT_EQUAL:
            case PcodeOp.FLOAT_NOTEQUAL:
            case PcodeOp.FLOAT_NAN:
            case PcodeOp.FLOAT_NEG:
            case PcodeOp.FLOAT_ABS:
            case PcodeOp.FLOAT_SQRT:
            case PcodeOp.FLOAT_CEIL:
            case PcodeOp.FLOAT_FLOOR:
            case PcodeOp.FLOAT_ROUND:
            case PcodeOp.FLOAT_TRUNC:
                return true;
            default:
                return false;
        }
    }

    private static boolean isPointerVarnode(Varnode vn, int ptrSize) {
        Set<Varnode> visited = new HashSet<>();
        Deque<Varnode> queue = new ArrayDeque<>();
        Deque<Integer> depths = new ArrayDeque<>();
        queue.add(vn);
        depths.add(Integer.valueOf(0));
        visited.add(vn);

        while (!queue.isEmpty()) {
            Varnode cur = queue.removeFirst();
            int depth = depths.removeFirst().intValue();
            Iterator<PcodeOp> desc = cur.getDescendants();
            while (desc != null && desc.hasNext()) {
                PcodeOp use = desc.next();
                if (use == null) {
                    continue;
                }
                int op = use.getOpcode();
                if ((op == PcodeOp.LOAD || op == PcodeOp.STORE)
                        && use.getNumInputs() >= 2 && use.getInput(1) == cur) {
                    return true;
                }
                if (op == PcodeOp.CALLIND && use.getNumInputs() >= 1 && use.getInput(0) == cur) {
                    return true;
                }
                if ((op == PcodeOp.PTRADD || op == PcodeOp.PTRSUB)
                        && use.getNumInputs() >= 1 && use.getInput(0) == cur) {
                    return true;
                }
                if (depth < 3 && (op == PcodeOp.COPY || op == PcodeOp.CAST
                        || op == PcodeOp.MULTIEQUAL || op == PcodeOp.INT_ADD || op == PcodeOp.INT_SUB)) {
                    boolean follow = true;
                    if (op == PcodeOp.INT_ADD && use.getNumInputs() >= 2) {
                        Varnode other = use.getInput(0) == cur ? use.getInput(1) : use.getInput(0);
                        follow = other != null && (other.isConstant() || isIndexScaling(other));
                    } else if (op == PcodeOp.INT_SUB && use.getNumInputs() >= 2) {
                        follow = use.getInput(0) == cur;
                    }
                    if (follow) {
                        Varnode out = use.getOutput();
                        if (out != null && out.getSize() == ptrSize && visited.add(out)) {
                            queue.add(out);
                            depths.add(Integer.valueOf(depth + 1));
                        }
                    }
                }
            }
        }
        return false;
    }

    private static List<SiteRecord> coalesceSimdSites(List<SiteRecord> rawSites) {
        if (rawSites.size() <= 1) {
            return rawSites;
        }
        Map<SimdGroupKey, List<SiteRecord>> groups = new LinkedHashMap<>();
        for (SiteRecord site : rawSites) {
            SimdGroupKey key = new SimdGroupKey(
                    site.siteRva,
                    site.access,
                    site.owner,
                    site.derefPath,
                    site.indexed,
                    site.alternatives);
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(site);
        }

        List<SiteRecord> coalesced = new ArrayList<>(rawSites.size());
        for (List<SiteRecord> group : groups.values()) {
            if (group.size() == 4 && isContiguousSimdLanes(group, 4)) {
                coalesced.add(mergeSimdGroup(group));
            } else if (group.size() == 2 && isContiguousSimdLanes(group, 8)) {
                coalesced.add(mergeSimdGroup(group));
            } else {
                coalesced.addAll(group);
            }
        }
        return coalesced;
    }

    private static boolean isContiguousSimdLanes(List<SiteRecord> group, int expectedWidth) {
        for (SiteRecord site : group) {
            if (site.width != expectedWidth) {
                return false;
            }
        }
        group.sort(Comparator.comparingLong(s -> s.offset));
        long base = group.get(0).offset;
        for (int i = 1; i < group.size(); i++) {
            if (group.get(i).offset != base + (long) expectedWidth * i) {
                return false;
            }
        }
        return true;
    }

    private static SiteRecord mergeSimdGroup(List<SiteRecord> group) {
        SiteRecord first = group.get(0);
        Set<String> mergedLims = new LinkedHashSet<>();
        for (SiteRecord site : group) {
            mergedLims.addAll(site.limitations);
        }
        List<String> lims = new ArrayList<>(mergedLims);
        Collections.sort(lims);
        return new SiteRecord(
                first.siteRva,
                first.access,
                16,
                "vector",
                first.owner,
                first.derefPath,
                first.offset,
                first.indexed,
                first.alternatives,
                lims);
    }

    private static SiteRecord buildSiteRecord(
            long siteRva,
            String access,
            int width,
            String valueKind,
            TraceOutcome outcome,
            Map<Integer, String> typeHints) {
        OwnerRecord owner = OwnerRecord.fromResolution(outcome.primary, typeHints);
        List<AlternativeRecord> alts = new ArrayList<>();
        for (Resolution r : outcome.alternatives) {
            if (alts.size() >= MAX_PHI_ALTERNATIVES) {
                break;
            }
            alts.add(new AlternativeRecord(
                    OwnerRecord.fromResolution(r, typeHints),
                    r.derefPath,
                    r.offset,
                    r.indexed));
        }
        List<String> limitations = new ArrayList<>(outcome.limitations);
        Collections.sort(limitations);
        return new SiteRecord(
                siteRva,
                access,
                width,
                valueKind,
                owner,
                outcome.primary.derefPath,
                outcome.primary.offset,
                outcome.primary.indexed,
                alts,
                limitations);
    }

    private static String sanitizeReason(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder();
        boolean prevSpace = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
            } else if (Character.isWhitespace(c)) {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
            } else {
                sb.append(c);
                prevSpace = false;
            }
            if (sb.length() >= MAX_REASON_LEN) {
                break;
            }
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private ExportRequest readRequest(Path requestPath) throws IOException {
        byte[] raw = Files.readAllBytes(requestPath);
        if (raw.length == 0 || raw.length > MAX_REQUEST_BYTES) {
            throw new IllegalArgumentException("Request file is empty or exceeds size limit");
        }
        String text = new String(raw, StandardCharsets.UTF_8);
        if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
            text = text.substring(1);
        }
        Object parsed = new JsonParser(text).parse();
        Map<String, Object> root = JsonParser.asObject(parsed, "request root");

        String build = JsonParser.optionalString(root, "build", "");
        long expectedImageBase = JsonParser.optionalLong(root, "expected_image_base", 0L);
        int decompileTimeout = (int) clampLong(
                JsonParser.optionalLong(root, "decompile_timeout_secs", DEFAULT_DECOMPILE_TIMEOUT_SECS),
                1L,
                MAX_DECOMPILE_TIMEOUT_SECS);
        long batchTimeout = Math.max(
                1L,
                JsonParser.optionalLong(root, "batch_timeout_secs", DEFAULT_BATCH_TIMEOUT_SECS));
        int maxFunctions = (int) clampLong(
                JsonParser.optionalLong(root, "max_functions", DEFAULT_MAX_FUNCTIONS),
                1L,
                MAX_FUNCTIONS_LIMIT);
        String analysisMode = JsonParser.optionalString(root, "analysis_mode", "targeted");
        String exporterSha256 = JsonParser.optionalString(root, "exporter_sha256", "");

        Map<Long, TargetSpec> dedupTargets = new LinkedHashMap<>();
        Object targetsRaw = root.get("targets");
        if (targetsRaw != null) {
            List<Object> targetList = JsonParser.asArray(targetsRaw, "targets");
            for (Object item : targetList) {
                Map<String, Object> tObj = JsonParser.asObject(item, "target entry");
                if (!tObj.containsKey("rva")) {
                    throw new IllegalArgumentException("target entry missing rva");
                }
                long rva = JsonParser.asLong(tObj.get("rva"), "target.rva");
                if (rva < 0L || rva > 0xFFFFFFFFL) {
                    throw new IllegalArgumentException("target.rva out of 32-bit range: " + rva);
                }
                TargetSpec spec = dedupTargets.get(Long.valueOf(rva));
                if (spec == null) {
                    if (dedupTargets.size() >= maxFunctions) {
                        continue;
                    }
                    spec = new TargetSpec(rva, new LinkedHashMap<>());
                    dedupTargets.put(Long.valueOf(rva), spec);
                }
                Object hintsRaw = tObj.get("type_hints");
                if (hintsRaw != null) {
                    List<Object> hints = JsonParser.asArray(hintsRaw, "type_hints");
                    for (Object hItem : hints) {
                        Map<String, Object> hObj = JsonParser.asObject(hItem, "type_hint");
                        if (hObj.containsKey("param_index") && hObj.get("type_name") instanceof String) {
                            long idx = JsonParser.asLong(hObj.get("param_index"), "param_index");
                            String typeName = sanitizeReason((String) hObj.get("type_name"), "");
                            if (idx >= 0 && idx < 64 && !typeName.isEmpty()) {
                                spec.typeHints.putIfAbsent(Integer.valueOf((int) idx), typeName);
                            }
                        }
                    }
                }
            }
        }

        return new ExportRequest(
                build,
                expectedImageBase,
                decompileTimeout,
                batchTimeout,
                maxFunctions,
                analysisMode,
                exporterSha256,
                new ArrayList<>(dedupTargets.values()));
    }

    private static long clampLong(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }

    private String renderOutput(ExportRequest req, List<FunctionRecord> records) {
        String toolVersion = Application.getApplicationVersion();
        if (toolVersion == null || toolVersion.isEmpty()) {
            toolVersion = "unknown";
        }
        String jdkVersion = System.getProperty("java.version", "unknown");

        JsonWriter w = new JsonWriter();
        w.beginObject();
        w.key("schema").writeString(SCHEMA);
        w.key("build").writeString(req.build);
        w.key("image_base").writeUnsignedLong(imageBase);
        w.key("provider").writeString(PROVIDER);
        w.key("tool_version").writeString(toolVersion);
        w.key("jdk_version").writeString(jdkVersion);
        w.key("exporter_sha256").writeString(req.exporterSha256);

        w.key("settings").beginObject();
        w.key("decompile_timeout_secs").writeInt(req.decompileTimeoutSecs);
        w.key("max_functions").writeInt(req.maxFunctions);
        w.key("analysis_mode").writeString(req.analysisMode);
        w.key("simplify_style").writeString(SIMPLIFY_STYLE);
        w.key("c_output").writeBool(false);
        w.endObject();

        w.key("functions").beginArray();
        for (FunctionRecord fn : records) {
            writeFunctionRecord(w, fn);
        }
        w.endArray();
        w.endObject();
        return w.toString() + "\n";
    }

    private static void writeFunctionRecord(JsonWriter w, FunctionRecord fn) {
        w.beginObject();
        w.key("entry_rva").writeUnsignedLong(fn.entryRva);
        w.key("status").writeString(fn.status);
        if (fn.reason != null) {
            w.key("reason").writeString(fn.reason);
        } else {
            w.key("reason").writeNull();
        }

        w.key("sites").beginArray();
        for (SiteRecord site : fn.sites) {
            writeSiteRecord(w, site);
        }
        w.endArray();

        w.key("calls").beginArray();
        for (CallRecord call : fn.calls) {
            writeCallRecord(w, call);
        }
        w.endArray();

        w.key("signature");
        if (fn.signature != null) {
            writeSignatureRecord(w, fn.signature);
        } else {
            w.writeNull();
        }
        w.endObject();
    }

    private static void writeSiteRecord(JsonWriter w, SiteRecord site) {
        w.beginObject();
        w.key("site_rva").writeUnsignedLong(site.siteRva);
        w.key("access").writeString(site.access);
        w.key("width").writeInt(site.width);
        w.key("value_kind").writeString(site.valueKind);
        w.key("owner");
        writeOwnerRecord(w, site.owner);

        w.key("deref_path").beginArray();
        for (Long d : site.derefPath) {
            w.writeLong(d.longValue());
        }
        w.endArray();

        w.key("offset").writeLong(site.offset);
        w.key("indexed").writeBool(site.indexed);

        w.key("alternatives").beginArray();
        for (AlternativeRecord alt : site.alternatives) {
            w.beginObject();
            w.key("owner");
            writeOwnerRecord(w, alt.owner);
            w.key("deref_path").beginArray();
            for (Long d : alt.derefPath) {
                w.writeLong(d.longValue());
            }
            w.endArray();
            w.key("offset").writeLong(alt.offset);
            w.key("indexed").writeBool(alt.indexed);
            w.endObject();
        }
        w.endArray();

        w.key("limitations").beginArray();
        for (String lim : site.limitations) {
            w.writeString(lim);
        }
        w.endArray();
        w.endObject();
    }

    private static void writeOwnerRecord(JsonWriter w, OwnerRecord owner) {
        w.beginObject();
        w.key("kind").writeString(owner.kind);
        if ("param".equals(owner.kind)) {
            w.key("index").writeInt(owner.paramIndex);
            w.key("evidence").writeString(owner.evidence);
            if (owner.typeName != null) {
                w.key("type_name").writeString(owner.typeName);
            }
        } else if ("global".equals(owner.kind)) {
            w.key("global_rva").writeUnsignedLong(owner.globalRva);
            w.key("evidence").writeString(owner.evidence);
        } else {
            w.key("evidence").writeString(owner.evidence);
        }
        w.endObject();
    }

    private static void writeCallRecord(JsonWriter w, CallRecord call) {
        w.beginObject();
        w.key("site_rva").writeUnsignedLong(call.siteRva);
        w.key("callee_rva");
        if (call.calleeRva != null) {
            w.writeUnsignedLong(call.calleeRva.longValue());
        } else {
            w.writeNull();
        }
        w.key("indirect").writeBool(call.indirect);

        w.key("arg_flows").beginArray();
        for (ArgFlowRecord arg : call.argFlows) {
            w.beginObject();
            w.key("arg_index").writeInt(arg.argIndex);
            w.key("source_kind").writeString(arg.sourceKind);
            w.key("param_index");
            if (arg.paramIndex != null) {
                w.writeInt(arg.paramIndex.intValue());
            } else {
                w.writeNull();
            }
            w.key("global_rva");
            if (arg.globalRva != null) {
                w.writeUnsignedLong(arg.globalRva.longValue());
            } else {
                w.writeNull();
            }
            w.key("deref_path").beginArray();
            for (Long d : arg.derefPath) {
                w.writeLong(d.longValue());
            }
            w.endArray();
            w.key("offset").writeLong(arg.offset);
            w.key("is_deref").writeBool(arg.isDeref);
            w.endObject();
        }
        w.endArray();
        w.endObject();
    }

    private static void writeSignatureRecord(JsonWriter w, SignatureRecord sig) {
        w.beginObject();
        w.key("calling_convention").writeString(sig.callingConvention);
        w.key("param_count").writeInt(sig.paramCount);
        w.key("params").beginArray();
        for (ParamRecord p : sig.params) {
            w.beginObject();
            w.key("index").writeInt(p.index);
            w.key("storage").writeString(p.storage);
            w.key("size").writeInt(p.size);
            w.key("kind").writeString(p.kind);
            w.endObject();
        }
        w.endArray();
        w.key("return_storage").writeString(sig.returnStorage);
        w.key("return_size").writeInt(sig.returnSize);
        w.key("return_kind").writeString(sig.returnKind);
        w.key("mutates_memory").writeBool(sig.mutatesMemory);
        w.endObject();
    }

    private static void writeAtomicUtf8(Path outputPath, String content) throws IOException {
        Path absOut = outputPath.toAbsolutePath();
        Path parent = absOut.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmpPath = absOut.resolveSibling(absOut.getFileName().toString() + ".tmp");
        try {
            Files.write(tmpPath, content.getBytes(StandardCharsets.UTF_8));
            try {
                Files.move(
                        tmpPath,
                        absOut,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmpPath, absOut, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            try {
                Files.deleteIfExists(tmpPath);
            } catch (IOException ignored) {
                // Best-effort temp cleanup.
            }
        }
    }

    // --- Internal data structures ---

    private enum RootKind {
        PARAM,
        GLOBAL,
        UNKNOWN,
        STACK_ROOT,
        CONSTANT,
        CYCLE
    }

    private static final class TraceBudget {
        int steps = 0;
    }

    private static final class Resolution {
        final RootKind kind;
        final int paramIndex;
        final long globalRva;
        final List<Long> derefPath;
        long offset;
        boolean indexed;

        private Resolution(
                RootKind kind,
                int paramIndex,
                long globalRva,
                List<Long> derefPath,
                long offset,
                boolean indexed) {
            this.kind = kind;
            this.paramIndex = paramIndex;
            this.globalRva = globalRva;
            this.derefPath = derefPath;
            this.offset = offset;
            this.indexed = indexed;
        }

        static Resolution param(int index) {
            return new Resolution(RootKind.PARAM, index, 0L, new ArrayList<>(), 0L, false);
        }

        static Resolution global(long globalRva) {
            return new Resolution(RootKind.GLOBAL, -1, globalRva, new ArrayList<>(), 0L, false);
        }

        static Resolution unknown() {
            return new Resolution(RootKind.UNKNOWN, -1, 0L, new ArrayList<>(), 0L, false);
        }

        static Resolution stackRoot() {
            return new Resolution(RootKind.STACK_ROOT, -1, 0L, new ArrayList<>(), 0L, false);
        }

        static Resolution constant() {
            return new Resolution(RootKind.CONSTANT, -1, 0L, new ArrayList<>(), 0L, false);
        }

        static Resolution cycle() {
            return new Resolution(RootKind.CYCLE, -1, 0L, new ArrayList<>(), 0L, false);
        }

        Resolution copyWithKind(RootKind newKind) {
            return new Resolution(
                    newKind,
                    newKind == RootKind.PARAM ? paramIndex : -1,
                    newKind == RootKind.GLOBAL ? globalRva : 0L,
                    new ArrayList<>(derefPath),
                    offset,
                    indexed);
        }

        boolean sameLocation(Resolution other) {
            return kind == other.kind
                    && paramIndex == other.paramIndex
                    && globalRva == other.globalRva
                    && offset == other.offset
                    && derefPath.equals(other.derefPath);
        }
    }

    private static final class TraceState {
        final List<Resolution> paths = new ArrayList<>();
        final Set<String> limitations = new LinkedHashSet<>();

        static TraceState single(Resolution res) {
            TraceState s = new TraceState();
            s.paths.add(res);
            return s;
        }

        void addPath(Resolution candidate) {
            for (Resolution existing : paths) {
                if (existing.sameLocation(candidate)) {
                    existing.indexed = existing.indexed || candidate.indexed;
                    return;
                }
            }
            if (paths.size() < MAX_PHI_BRANCHES) {
                paths.add(candidate);
            } else {
                limitations.add("phi_alternatives");
            }
        }

        void addOffset(long delta) {
            for (Resolution r : paths) {
                if (r.kind != RootKind.CYCLE) {
                    r.offset += delta;
                }
            }
        }

        void markIndexed() {
            for (Resolution r : paths) {
                r.indexed = true;
            }
        }

        void applyDeref() {
            List<Resolution> updated = new ArrayList<>(paths.size());
            for (Resolution r : paths) {
                if (r.kind == RootKind.CYCLE) {
                    updated.add(r);
                    continue;
                }
                if (r.kind == RootKind.STACK_ROOT || r.kind == RootKind.CONSTANT) {
                    Resolution unk = Resolution.unknown();
                    unk.indexed = r.indexed;
                    updated.add(unk);
                    continue;
                }
                if (r.derefPath.size() >= MAX_DEREF_DEPTH) {
                    limitations.add("deref_limit");
                    Resolution unk = Resolution.unknown();
                    unk.indexed = r.indexed;
                    updated.add(unk);
                    continue;
                }
                r.derefPath.add(Long.valueOf(r.offset));
                r.offset = 0L;
                updated.add(r);
            }
            paths.clear();
            for (Resolution r : updated) {
                addPath(r);
            }
        }

        boolean isSingleUnknown() {
            return paths.size() == 1 && paths.get(0).kind == RootKind.UNKNOWN;
        }

        boolean hasConcretePointerBase() {
            for (Resolution r : paths) {
                if (r.kind == RootKind.PARAM || r.kind == RootKind.GLOBAL) {
                    return true;
                }
            }
            return false;
        }

        boolean isAllStackOrConst() {
            if (paths.isEmpty()) {
                return false;
            }
            for (Resolution r : paths) {
                if (r.kind != RootKind.STACK_ROOT && r.kind != RootKind.CONSTANT && r.kind != RootKind.CYCLE) {
                    return false;
                }
            }
            return true;
        }
    }

    private static final class TraceOutcome {
        final Resolution primary;
        final List<Resolution> alternatives;
        final Set<String> limitations;

        private TraceOutcome(
                Resolution primary,
                List<Resolution> alternatives,
                Set<String> limitations) {
            this.primary = primary;
            this.alternatives = alternatives;
            this.limitations = limitations;
        }

        static TraceOutcome fromState(TraceState state) {
            Set<String> lims = new LinkedHashSet<>(state.limitations);
            if (state.isAllStackOrConst()) {
                Resolution stackOrConst = state.paths.get(0);
                return new TraceOutcome(stackOrConst, Collections.emptyList(), lims);
            }
            if (state.paths.size() == 1) {
                Resolution only = state.paths.get(0);
                if (only.kind == RootKind.UNKNOWN) {
                    lims.add("untraced_base");
                }
                return new TraceOutcome(only, Collections.emptyList(), lims);
            }

            List<Resolution> alts = new ArrayList<>();
            boolean anyIndexed = false;
            for (Resolution r : state.paths) {
                anyIndexed = anyIndexed || r.indexed;
                Resolution normalized = (r.kind == RootKind.STACK_ROOT
                        || r.kind == RootKind.CONSTANT
                        || r.kind == RootKind.CYCLE)
                        ? r.copyWithKind(RootKind.UNKNOWN)
                        : r;
                boolean duplicate = false;
                for (Resolution existing : alts) {
                    if (existing.sameLocation(normalized)) {
                        existing.indexed = existing.indexed || normalized.indexed;
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate && alts.size() < MAX_PHI_ALTERNATIVES) {
                    alts.add(normalized);
                }
            }
            lims.add("phi_alternatives");
            Resolution unk = Resolution.unknown();
            unk.indexed = anyIndexed;
            return new TraceOutcome(unk, alts, lims);
        }

        boolean isStackOrConstNoiseOnly() {
            return alternatives.isEmpty()
                    && (primary.kind == RootKind.STACK_ROOT
                            || primary.kind == RootKind.CONSTANT
                            || primary.kind == RootKind.CYCLE);
        }

        boolean isUntracedZeroNoise() {
            return alternatives.isEmpty()
                    && primary.kind == RootKind.UNKNOWN
                    && primary.offset == 0L
                    && primary.derefPath.isEmpty();
        }
    }

    private static final class ExportRequest {
        final String build;
        final long expectedImageBase;
        final int decompileTimeoutSecs;
        final long batchTimeoutSecs;
        final int maxFunctions;
        final String analysisMode;
        final String exporterSha256;
        final List<TargetSpec> targets;

        ExportRequest(
                String build,
                long expectedImageBase,
                int decompileTimeoutSecs,
                long batchTimeoutSecs,
                int maxFunctions,
                String analysisMode,
                String exporterSha256,
                List<TargetSpec> targets) {
            this.build = build;
            this.expectedImageBase = expectedImageBase;
            this.decompileTimeoutSecs = decompileTimeoutSecs;
            this.batchTimeoutSecs = batchTimeoutSecs;
            this.maxFunctions = maxFunctions;
            this.analysisMode = analysisMode;
            this.exporterSha256 = exporterSha256;
            this.targets = targets;
        }
    }

    private static final class TargetSpec {
        final long rva;
        final Map<Integer, String> typeHints;

        TargetSpec(long rva, Map<Integer, String> typeHints) {
            this.rva = rva;
            this.typeHints = typeHints;
        }
    }

    private static final class OwnerRecord {
        final String kind;
        final int paramIndex;
        final long globalRva;
        final String evidence;
        final String typeName;

        OwnerRecord(String kind, int paramIndex, long globalRva, String evidence, String typeName) {
            this.kind = kind;
            this.paramIndex = paramIndex;
            this.globalRva = globalRva;
            this.evidence = evidence;
            this.typeName = typeName;
        }

        static OwnerRecord fromResolution(Resolution res, Map<Integer, String> typeHints) {
            if (res.kind == RootKind.PARAM) {
                String typeName = typeHints != null ? typeHints.get(Integer.valueOf(res.paramIndex)) : null;
                if (typeName != null && !typeName.isEmpty()) {
                    String evidence = res.paramIndex == 0 ? "rtti_this" : "type_hint";
                    return new OwnerRecord("param", res.paramIndex, 0L, evidence, typeName);
                }
                return new OwnerRecord("param", res.paramIndex, 0L, "decompiler_param", null);
            }
            if (res.kind == RootKind.GLOBAL) {
                return new OwnerRecord("global", -1, res.globalRva, "global_ref", null);
            }
            return new OwnerRecord("unknown", -1, 0L, "unknown", null);
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof OwnerRecord)) {
                return false;
            }
            OwnerRecord o = (OwnerRecord) obj;
            return paramIndex == o.paramIndex
                    && globalRva == o.globalRva
                    && Objects.equals(kind, o.kind)
                    && Objects.equals(evidence, o.evidence)
                    && Objects.equals(typeName, o.typeName);
        }

        @Override
        public int hashCode() {
            return Objects.hash(kind, paramIndex, globalRva, evidence, typeName);
        }
    }

    private static final class AlternativeRecord {
        final OwnerRecord owner;
        final List<Long> derefPath;
        final long offset;
        final boolean indexed;

        AlternativeRecord(OwnerRecord owner, List<Long> derefPath, long offset, boolean indexed) {
            this.owner = owner;
            this.derefPath = Collections.unmodifiableList(new ArrayList<>(derefPath));
            this.offset = offset;
            this.indexed = indexed;
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof AlternativeRecord)) {
                return false;
            }
            AlternativeRecord o = (AlternativeRecord) obj;
            return offset == o.offset
                    && Objects.equals(owner, o.owner)
                    && Objects.equals(derefPath, o.derefPath);
        }

        @Override
        public int hashCode() {
            return Objects.hash(owner, derefPath, offset);
        }
    }

    private static final class SimdGroupKey {
        final long siteRva;
        final String access;
        final OwnerRecord owner;
        final List<Long> derefPath;
        final boolean indexed;
        final List<AlternativeRecord> alternatives;

        SimdGroupKey(
                long siteRva,
                String access,
                OwnerRecord owner,
                List<Long> derefPath,
                boolean indexed,
                List<AlternativeRecord> alternatives) {
            this.siteRva = siteRva;
            this.access = access;
            this.owner = owner;
            this.derefPath = derefPath;
            this.indexed = indexed;
            this.alternatives = alternatives;
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof SimdGroupKey)) {
                return false;
            }
            SimdGroupKey o = (SimdGroupKey) obj;
            return siteRva == o.siteRva
                    && indexed == o.indexed
                    && Objects.equals(access, o.access)
                    && Objects.equals(owner, o.owner)
                    && Objects.equals(derefPath, o.derefPath)
                    && Objects.equals(alternatives, o.alternatives);
        }

        @Override
        public int hashCode() {
            return Objects.hash(siteRva, access, owner, derefPath, indexed, alternatives);
        }
    }

    private static final class SiteKey {
        final long siteRva;
        final OwnerRecord owner;
        final List<Long> derefPath;
        final long offset;
        final int width;
        final List<AlternativeRecord> alternatives;

        SiteKey(
                long siteRva,
                OwnerRecord owner,
                List<Long> derefPath,
                long offset,
                int width,
                List<AlternativeRecord> alternatives) {
            this.siteRva = siteRva;
            this.owner = owner;
            this.derefPath = derefPath;
            this.offset = offset;
            this.width = width;
            this.alternatives = alternatives;
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof SiteKey)) {
                return false;
            }
            SiteKey o = (SiteKey) obj;
            return siteRva == o.siteRva
                    && offset == o.offset
                    && width == o.width
                    && Objects.equals(owner, o.owner)
                    && Objects.equals(derefPath, o.derefPath)
                    && Objects.equals(alternatives, o.alternatives);
        }

        @Override
        public int hashCode() {
            return Objects.hash(siteRva, owner, derefPath, offset, width, alternatives);
        }
    }

    private static final class SiteRecord {
        final long siteRva;
        String access;
        final int width;
        String valueKind;
        final OwnerRecord owner;
        final List<Long> derefPath;
        final long offset;
        boolean indexed;
        final List<AlternativeRecord> alternatives;
        final List<String> limitations;

        SiteRecord(
                long siteRva,
                String access,
                int width,
                String valueKind,
                OwnerRecord owner,
                List<Long> derefPath,
                long offset,
                boolean indexed,
                List<AlternativeRecord> alternatives,
                List<String> limitations) {
            this.siteRva = siteRva;
            this.access = access;
            this.width = width;
            this.valueKind = valueKind;
            this.owner = owner;
            this.derefPath = Collections.unmodifiableList(new ArrayList<>(derefPath));
            this.offset = offset;
            this.indexed = indexed;
            this.alternatives = alternatives;
            this.limitations = new ArrayList<>(limitations);
        }

        void mergeWith(SiteRecord other) {
            if (!this.access.equals(other.access)) {
                this.access = "read_write";
            }
            this.indexed = this.indexed || other.indexed;
            if (kindPriority(other.valueKind) > kindPriority(this.valueKind)) {
                this.valueKind = other.valueKind;
            }
            if (!other.limitations.isEmpty()) {
                Set<String> mergedLims = new LinkedHashSet<>(this.limitations);
                mergedLims.addAll(other.limitations);
                this.limitations.clear();
                this.limitations.addAll(mergedLims);
                Collections.sort(this.limitations);
            }
        }

        private static int kindPriority(String kind) {
            switch (kind) {
                case "float":
                case "vector":
                case "pointer":
                    return 3;
                case "int":
                    return 2;
                default:
                    return 1;
            }
        }
    }

    private static final class ArgFlowRecord {
        final int argIndex;
        final String sourceKind;
        final Integer paramIndex;
        final Long globalRva;
        final List<Long> derefPath;
        final long offset;
        final boolean isDeref;

        ArgFlowRecord(
                int argIndex,
                String sourceKind,
                Integer paramIndex,
                Long globalRva,
                List<Long> derefPath,
                long offset,
                boolean isDeref) {
            this.argIndex = argIndex;
            this.sourceKind = sourceKind;
            this.paramIndex = paramIndex;
            this.globalRva = globalRva;
            this.derefPath = derefPath;
            this.offset = offset;
            this.isDeref = isDeref;
        }

        static ArgFlowRecord fromTrace(int argIndex, TraceOutcome outcome) {
            if (!outcome.alternatives.isEmpty()) {
                return new ArgFlowRecord(
                        argIndex, "unknown", null, null, Collections.emptyList(), 0L, false);
            }
            Resolution r = outcome.primary;
            boolean isDeref = !r.derefPath.isEmpty();
            if (r.kind == RootKind.PARAM) {
                String kind = (!isDeref && r.offset == 0L) ? "param" : "param_field";
                return new ArgFlowRecord(
                        argIndex,
                        kind,
                        Integer.valueOf(r.paramIndex),
                        null,
                        new ArrayList<>(r.derefPath),
                        r.offset,
                        isDeref);
            }
            if (r.kind == RootKind.GLOBAL) {
                String kind = isDeref ? "global_deref" : "global";
                return new ArgFlowRecord(
                        argIndex,
                        kind,
                        null,
                        Long.valueOf(r.globalRva),
                        new ArrayList<>(r.derefPath),
                        r.offset,
                        isDeref);
            }
            return new ArgFlowRecord(
                    argIndex, "unknown", null, null, Collections.emptyList(), 0L, false);
        }
    }

    private static final class CallRecord {
        final long siteRva;
        final Long calleeRva;
        final boolean indirect;
        final List<ArgFlowRecord> argFlows;

        CallRecord(long siteRva, Long calleeRva, boolean indirect, List<ArgFlowRecord> argFlows) {
            this.siteRva = siteRva;
            this.calleeRva = calleeRva;
            this.indirect = indirect;
            this.argFlows = argFlows;
        }
    }

    private static final class ParamRecord {
        final int index;
        final String storage;
        final int size;
        final String kind;

        ParamRecord(int index, String storage, int size, String kind) {
            this.index = index;
            this.storage = storage;
            this.size = size;
            this.kind = kind;
        }
    }

    private static final class SignatureRecord {
        final String callingConvention;
        final int paramCount;
        final List<ParamRecord> params;
        final String returnStorage;
        final int returnSize;
        final String returnKind;
        final boolean mutatesMemory;

        SignatureRecord(
                String callingConvention,
                int paramCount,
                List<ParamRecord> params,
                String returnStorage,
                int returnSize,
                String returnKind,
                boolean mutatesMemory) {
            this.callingConvention = callingConvention;
            this.paramCount = paramCount;
            this.params = params;
            this.returnStorage = returnStorage;
            this.returnSize = returnSize;
            this.returnKind = returnKind;
            this.mutatesMemory = mutatesMemory;
        }
    }

    private static final class FunctionRecord {
        final long entryRva;
        final String status;
        final String reason;
        final List<SiteRecord> sites;
        final List<CallRecord> calls;
        final SignatureRecord signature;

        private FunctionRecord(
                long entryRva,
                String status,
                String reason,
                List<SiteRecord> sites,
                List<CallRecord> calls,
                SignatureRecord signature) {
            this.entryRva = entryRva;
            this.status = status;
            this.reason = reason;
            this.sites = sites;
            this.calls = calls;
            this.signature = signature;
        }

        static FunctionRecord ok(
                long entryRva,
                List<SiteRecord> sites,
                List<CallRecord> calls,
                SignatureRecord signature) {
            return new FunctionRecord(entryRva, "ok", null, sites, calls, signature);
        }

        static FunctionRecord failed(long entryRva, String status, String reason) {
            return new FunctionRecord(
                    entryRva,
                    status,
                    reason,
                    Collections.emptyList(),
                    Collections.emptyList(),
                    null);
        }
    }

    // --- Self-contained RFC 8259 JSON parser & writer ---

    private static final class JsonParser {
        private final String src;
        private int pos = 0;

        JsonParser(String src) {
            this.src = src;
        }

        Object parse() {
            skipWhitespace();
            Object value = parseValue();
            skipWhitespace();
            if (pos != src.length()) {
                throw new IllegalArgumentException("Unexpected trailing JSON data at offset " + pos);
            }
            return value;
        }

        private Object parseValue() {
            skipWhitespace();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON input");
            }
            char c = src.charAt(pos);
            switch (c) {
                case '{':
                    return parseObject();
                case '[':
                    return parseArray();
                case '"':
                    return parseString();
                case 't':
                    return parseLiteral("true", Boolean.TRUE);
                case 'f':
                    return parseLiteral("false", Boolean.FALSE);
                case 'n':
                    return parseLiteral("null", null);
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected token '" + c + "' at offset " + pos);
            }
        }

        private Map<String, Object> parseObject() {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expect(':');
                Object val = parseValue();
                map.put(key, val);
                skipWhitespace();
                if (peek('}')) {
                    pos++;
                    return map;
                }
                expect(',');
            }
        }

        private List<Object> parseArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWhitespace();
                if (peek(']')) {
                    pos++;
                    return list;
                }
                expect(',');
            }
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape in JSON string");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"':
                        case '\\':
                        case '/':
                            sb.append(esc);
                            break;
                        case 'b':
                            sb.append('\b');
                            break;
                        case 'f':
                            sb.append('\f');
                            break;
                        case 'n':
                            sb.append('\n');
                            break;
                        case 'r':
                            sb.append('\r');
                            break;
                        case 't':
                            sb.append('\t');
                            break;
                        case 'u':
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Incomplete unicode escape");
                            }
                            int codeUnit = Integer.parseInt(src.substring(pos, pos + 4), 16);
                            sb.append((char) codeUnit);
                            pos += 4;
                            break;
                        default:
                            throw new IllegalArgumentException("Invalid JSON escape '\\" + esc + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Number parseNumber() {
            int start = pos;
            boolean negative = false;
            if (peek('-')) {
                negative = true;
                pos++;
            }
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Invalid JSON number at " + start);
            }
            if (src.charAt(pos) == '0') {
                pos++;
            } else if (src.charAt(pos) >= '1' && src.charAt(pos) <= '9') {
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            } else {
                throw new IllegalArgumentException("Invalid JSON number at " + start);
            }
            boolean isFloat = false;
            if (pos < src.length() && src.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                int fracStart = pos;
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == fracStart) {
                    throw new IllegalArgumentException("Invalid JSON fraction at " + start);
                }
            }
            if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                    pos++;
                }
                int expStart = pos;
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == expStart) {
                    throw new IllegalArgumentException("Invalid JSON exponent at " + start);
                }
            }
            String token = src.substring(start, pos);
            if (isFloat) {
                return Double.valueOf(Double.parseDouble(token));
            }
            if (negative) {
                return Long.valueOf(Long.parseLong(token));
            }
            return Long.valueOf(Long.parseUnsignedLong(token));
        }

        private Object parseLiteral(String literal, Object value) {
            if (!src.startsWith(literal, pos)) {
                throw new IllegalArgumentException("Invalid JSON literal at " + pos);
            }
            pos += literal.length();
            return value;
        }

        private void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException(
                        "Expected '" + expected + "' at JSON offset " + pos);
            }
            pos++;
        }

        @SuppressWarnings("unchecked")
        static Map<String, Object> asObject(Object obj, String field) {
            if (!(obj instanceof Map<?, ?>)) {
                throw new IllegalArgumentException("Expected JSON object for " + field);
            }
            return (Map<String, Object>) obj;
        }

        @SuppressWarnings("unchecked")
        static List<Object> asArray(Object obj, String field) {
            if (!(obj instanceof List<?>)) {
                throw new IllegalArgumentException("Expected JSON array for " + field);
            }
            return (List<Object>) obj;
        }

        static String optionalString(Map<String, Object> obj, String key, String fallback) {
            Object val = obj.get(key);
            if (val == null) {
                return fallback;
            }
            if (!(val instanceof String)) {
                throw new IllegalArgumentException("Expected JSON string for " + key);
            }
            return (String) val;
        }

        static long optionalLong(Map<String, Object> obj, String key, long fallback) {
            Object val = obj.get(key);
            if (val == null) {
                return fallback;
            }
            return asLong(val, key);
        }

        static long asLong(Object val, String field) {
            if (val instanceof Long) {
                return ((Long) val).longValue();
            }
            if (val instanceof Integer) {
                return ((Integer) val).longValue();
            }
            throw new IllegalArgumentException("Expected JSON integer for " + field);
        }
    }

    private static final class JsonWriter {
        private final StringBuilder sb = new StringBuilder(4096);
        private final Deque<Character> containers = new ArrayDeque<>();
        private final Deque<Boolean> hasItems = new ArrayDeque<>();
        private boolean afterKey = false;
        private int indent = 0;

        JsonWriter beginObject() {
            beforeValue();
            sb.append('{');
            indent++;
            containers.push(Character.valueOf('{'));
            hasItems.push(Boolean.FALSE);
            return this;
        }

        JsonWriter endObject() {
            indent--;
            boolean hadItems = hasItems.pop().booleanValue();
            containers.pop();
            if (hadItems) {
                sb.append('\n');
                appendIndent();
            }
            sb.append('}');
            afterKey = false;
            return this;
        }

        JsonWriter beginArray() {
            beforeValue();
            sb.append('[');
            indent++;
            containers.push(Character.valueOf('['));
            hasItems.push(Boolean.FALSE);
            return this;
        }

        JsonWriter endArray() {
            indent--;
            boolean hadItems = hasItems.pop().booleanValue();
            containers.pop();
            if (hadItems) {
                sb.append('\n');
                appendIndent();
            }
            sb.append(']');
            afterKey = false;
            return this;
        }

        JsonWriter key(String name) {
            if (hasItems.peek().booleanValue()) {
                sb.append(',');
            }
            sb.append('\n');
            appendIndent();
            writeEscaped(name);
            sb.append(": ");
            hasItems.pop();
            hasItems.push(Boolean.TRUE);
            afterKey = true;
            return this;
        }

        JsonWriter writeString(String val) {
            beforeValue();
            if (val == null) {
                sb.append("null");
            } else {
                writeEscaped(val);
            }
            return this;
        }

        JsonWriter writeLong(long val) {
            beforeValue();
            sb.append(val);
            return this;
        }

        JsonWriter writeUnsignedLong(long val) {
            beforeValue();
            sb.append(Long.toUnsignedString(val));
            return this;
        }

        JsonWriter writeInt(int val) {
            beforeValue();
            sb.append(val);
            return this;
        }

        JsonWriter writeBool(boolean val) {
            beforeValue();
            sb.append(val ? "true" : "false");
            return this;
        }

        JsonWriter writeNull() {
            beforeValue();
            sb.append("null");
            return this;
        }

        private void beforeValue() {
            if (afterKey) {
                afterKey = false;
                return;
            }
            if (!containers.isEmpty() && containers.peek().charValue() == '[') {
                if (hasItems.peek().booleanValue()) {
                    sb.append(',');
                }
                sb.append('\n');
                appendIndent();
                hasItems.pop();
                hasItems.push(Boolean.TRUE);
            }
        }

        private void appendIndent() {
            for (int i = 0; i < indent; i++) {
                sb.append("  ");
            }
        }

        private void writeEscaped(String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"':
                        sb.append("\\\"");
                        break;
                    case '\\':
                        sb.append("\\\\");
                        break;
                    case '\b':
                        sb.append("\\b");
                        break;
                    case '\f':
                        sb.append("\\f");
                        break;
                    case '\n':
                        sb.append("\\n");
                        break;
                    case '\r':
                        sb.append("\\r");
                        break;
                    case '\t':
                        sb.append("\\t");
                        break;
                    default:
                        if (c < 0x20) {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                        break;
                }
            }
            sb.append('"');
        }

        @Override
        public String toString() {
            return sb.toString();
        }
    }
}
