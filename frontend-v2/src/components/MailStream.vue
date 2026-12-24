<script setup>
import { ref, computed } from 'vue'
import { useMailStore } from '../stores/mail'
import { Search, X, RotateCw, Inbox, Paperclip, Star, Menu, PenLine, CheckCheck, Trash2, Timer } from 'lucide-vue-next'
import TempContextStrip from './TempContextStrip.vue'

const store = useMailStore()
const searchInputRef = ref(null)
const localQuery = ref('')

const folderTitle = computed(() => {
  const map = {
    inbox: '收件箱',
    starred: '星标',
    sent: '已发送',
    drafts: '草稿',
    quarantine: '隔离区',
    trash: '废纸篓'
  }
  return map[store.selectedFolder] || store.selectedFolder
})

const formatSenderName = (raw) => {
  if (!raw) return '未知发件人'
  const match = raw.match(/^([^<]+)<([^>]+)>$/)
  if (match) {
    const name = match[1].trim().replace(/^["']|["']$/g, '')
    return name || match[2].trim()
  }
  return raw.trim()
}

const getInitial = (raw) => {
  const name = formatSenderName(raw)
  return (name.charAt(0) || '?').toUpperCase()
}

const extractQuickOtp = (mail) => {
  const text = `${mail.subject || ''} ${mail.preview || ''}`
  const m = text.match(/(?:验证码|代码|code|verification|passcode|otp)[^0-9A-Za-z]{0,18}\b([0-9]{4,8})\b/i)
  if (m) return m[1]
  const s = (mail.subject || '').match(/\b([0-9]{6})\b/)
  return s ? s[1] : null
}

let debounceTimer = null
const handleSearchInput = () => {
  clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => {
    store.searchQuery = localQuery.value.trim()
    store.fetchMails()
  }, 180)
}

const clearSearch = () => {
  localQuery.value = ''
  store.searchQuery = ''
  store.fetchMails()
}

const clearScopeFilter = () => {
  store.selectScope({
    domainId: null,
    mailboxId: null,
    labelId: null,
    smartFilter: null,
    recipientDomain: null,
    recipientAddress: null
  })
}

// Classification tags (域:/收件人:) duplicate the recipient line below; hide
// them as chips and keep only user-facing tags.
const visibleTags = (mail) =>
  (mail.tags || []).filter(
    t => typeof t === 'string' && !t.startsWith('域:') && !t.startsWith('收件人:')
  )

// Original recipient (catch-all alias) wins over the hub mailbox address;
// hidden when already filtering by that exact address.
const recipientLine = (mail) => {
  const addr = (mail.recipient_address || '').trim()
  if (addr && store.selectedRecipientAddress !== addr.toLowerCase()) return addr
  if (!store.selectedMailboxId && mail.mailbox_address) return mail.mailbox_address
  return ''
}

const toggleStar = (mail) => {
  store.updateMailStatus(mail.id, { is_starred: !mail.is_starred })
}

const canBulkAct = computed(() => {
  if (store.isBulkOperating) return false
  // Bulk endpoints don't accept recipient filters yet; acting would widen
  // the scope beyond the visible list, so disable under 按域筛选.
  if (store.hasRecipientFilter) return false
  return store.streamUnreadOnly ? store.displayedMails.length > 0 : store.totalMails > 0
})

const handleBulkRead = async () => {
  if (!canBulkAct.value) return
  await store.markScopeRead()
}

const handleBulkDelete = async () => {
  if (!canBulkAct.value) return
  const isTrash = store.selectedFolder === 'trash'
  const scopePart = store.scopeLabel || '全部邮箱'
  const searchPart = store.searchQuery ? `（搜索「${store.searchQuery}」）` : ''
  const countHint = store.streamUnreadOnly ? '全部未读' : `全部 ${store.totalMails} 封`
  const ok = await store.askConfirm({
    title: isTrash ? '清空当前废纸篓' : '一键删除当前列表',
    message: isTrash
      ? `确认永久清空「${scopePart} · 废纸篓」${searchPart}中的${countHint}邮件吗？此操作无法撤销。`
      : `确认将「${scopePart} · ${folderTitle.value}」${searchPart}中的${countHint}邮件移入废纸篓吗？`,
    confirmText: isTrash ? '永久清空' : '移入废纸篓',
    danger: true
  })
  if (ok) {
    await store.deleteScopeMails({ permanent: isTrash })
  }
}

const formatTime = (iso) => {
  if (!iso) return ''
  const dt = new Date(iso)
  const now = new Date()
  if (dt.toDateString() === now.toDateString()) {
    return dt.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false })
  }
  const yesterday = new Date(now)
  yesterday.setDate(now.getDate() - 1)
  if (dt.toDateString() === yesterday.toDateString()) {
    return '昨天'
  }
  return `${dt.getMonth() + 1}月${dt.getDate()}日`
}

defineExpose({
  focusSearch: () => searchInputRef.value?.focus()
})
</script>

<template>
  <section class="flex-shrink-0 lg:border-r border-[var(--border-hairline)] flex flex-col select-none bg-[var(--bg-sheet)]">
    <!-- Stream Header -->
    <div class="px-4 pt-3.5 pb-3 border-b border-[var(--border-hairline)] space-y-2.5">
      <div class="flex items-center justify-between gap-2">
        <div class="flex items-center gap-2 min-w-0">
          <button
            @click="store.isMobileNavOpen = true"
            class="lg:hidden -ml-1.5 p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition flex-shrink-0"
            title="打开导航"
          >
            <Menu class="w-4 h-4" />
          </button>
          <h2 class="text-[14px] font-semibold tracking-[-0.01em] text-[var(--text-primary)] flex-shrink-0">
            {{ folderTitle }}
          </h2>
          <span class="text-[11.5px] font-mono tabular-nums text-[var(--text-muted)]">
            {{ store.streamUnreadOnly ? store.displayedMails.length : store.totalMails }}
          </span>
          <button
            v-if="store.scopeLabel"
            @click="clearScopeFilter"
            class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[var(--bg-pill)] hover:bg-[var(--bg-active)] text-[var(--text-primary)] text-[11px] font-mono min-w-0 max-w-[110px] sm:max-w-[150px] transition"
            title="清除筛选"
          >
            <span class="truncate">{{ store.scopeLabel }}</span>
            <X class="w-2.5 h-2.5 opacity-60 hover:opacity-100 flex-shrink-0" />
          </button>
        </div>

        <div class="flex items-center gap-1 flex-shrink-0">
          <!-- All / Unread Quick Filter -->
          <div class="inline-flex p-0.5 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[11px]">
            <button
              @click="store.streamUnreadOnly = false"
              :class="[
                'px-2 py-0.5 rounded-md transition',
                !store.streamUnreadOnly
                  ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
              ]"
            >
              全部
            </button>
            <button
              @click="store.streamUnreadOnly = true"
              :class="[
                'px-2 py-0.5 rounded-md transition',
                store.streamUnreadOnly
                  ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
              ]"
            >
              未读
            </button>
          </div>

          <button
            @click="store.fetchMails(true)"
            class="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
            title="同步收件箱"
          >
            <RotateCw :class="['w-3.5 h-3.5', { 'animate-spin text-[var(--text-primary)]': store.isLoadingMails }]" />
          </button>

          <button
            v-if="store.canCreateTemp"
            type="button"
            @click="store.openTempModal()"
            class="lg:hidden p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
            title="新建临时邮箱"
            aria-label="新建临时邮箱"
          >
            <Timer class="w-3.5 h-3.5" />
          </button>

          <button
            v-if="store.canSend"
            @click="store.openCompose()"
            class="lg:hidden p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
            title="撰写邮件"
          >
            <PenLine class="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <!-- Search Input -->
      <div class="relative">
        <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-2.5 sm:top-2" />
        <input
          ref="searchInputRef"
          v-model="localQuery"
          @input="handleSearchInput"
          type="text"
          placeholder="搜索邮件..."
          class="w-full h-9 sm:h-7.5 py-1.5 pl-8 pr-7 rounded-lg bg-[var(--bg-input)] border border-[var(--border-hairline)] focus:border-[var(--border-focus)] text-[12px] text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:outline-none transition"
        />
        <button
          v-if="localQuery"
          @click="clearSearch"
          class="absolute right-2 top-2.5 sm:top-2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
        >
          <X class="w-3.5 h-3.5" />
        </button>
      </div>

      <!-- Bulk Quick Actions Strip -->
      <div
        v-if="(store.streamUnreadOnly ? store.displayedMails.length : store.totalMails) > 0"
        class="flex items-center justify-between gap-2 pt-0.5 text-[11px]"
      >
        <span class="text-[var(--text-muted)] font-mono tabular-nums truncate">
          {{ store.streamUnreadOnly ? `未读 ${store.displayedMails.length} 封` : `共 ${store.totalMails} 封` }}
        </span>
        <div class="flex items-center gap-1 flex-shrink-0">
          <button
            type="button"
            @click="handleBulkRead"
            :disabled="!canBulkAct"
            class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-35 disabled:cursor-not-allowed transition"
            :title="store.hasRecipientFilter ? '按域筛选下暂不支持一键已读，请先清除筛选' : '将当前范围全部未读邮件标为已读'"
          >
            <CheckCheck class="w-3.5 h-3.5" />
            <span>一键已读</span>
          </button>
          <button
            type="button"
            @click="handleBulkDelete"
            :disabled="!canBulkAct"
            class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[var(--text-secondary)] hover:text-[var(--accent-rose,#f43f5e)] hover:bg-[var(--bg-hover)] disabled:opacity-35 disabled:cursor-not-allowed transition"
            :title="store.hasRecipientFilter ? '按域筛选下暂不支持一键删除，请先清除筛选' : store.selectedFolder === 'trash' ? '永久清空当前废纸篓' : '将当前范围邮件一键移入废纸篓'"
          >
            <Trash2 class="w-3.5 h-3.5" />
            <span>{{ store.selectedFolder === 'trash' ? '清空废纸篓' : '一键删除' }}</span>
          </button>
        </div>
      </div>
    </div>

    <TempContextStrip />

    <!-- Stream Rows -->
    <div class="flex-1 overflow-y-auto pb-safe">
      <!-- Skeleton -->
      <div v-if="store.isLoadingMails && store.mails.length === 0" class="p-4 space-y-4">
        <div v-for="n in 6" :key="n" class="animate-pulse flex items-start gap-3">
          <div class="w-8 h-8 rounded-full bg-[var(--bg-hover)] flex-shrink-0" />
          <div class="flex-1 space-y-2 pt-0.5">
            <div class="h-3 bg-[var(--bg-hover)] rounded w-1/3" />
            <div class="h-3 bg-[var(--bg-subtle)] rounded w-4/5" />
            <div class="h-2.5 bg-[var(--bg-subtle)] rounded w-3/5" />
          </div>
        </div>
      </div>

      <!-- Empty -->
      <div
        v-else-if="store.displayedMails.length === 0"
        class="h-full flex flex-col items-center justify-center p-8 text-center text-[var(--text-muted)] space-y-2"
      >
        <Inbox class="w-7 h-7 stroke-[1.3] opacity-50" />
        <p class="text-[12px]">{{ store.streamUnreadOnly ? '没有未读邮件' : '暂无信件' }}</p>
      </div>

      <!-- Items -->
      <div v-else class="divide-y divide-[var(--border-hairline)]">
        <article
          v-for="mail in store.displayedMails"
          :key="mail.id"
          @click="store.selectMail(mail)"
          :class="[
            'px-4 py-3 cursor-pointer transition relative group flex items-start gap-3',
            store.selectedMail?.id === mail.id
              ? 'bg-[var(--bg-active)]'
              : 'hover:bg-[var(--bg-hover)]'
          ]"
        >
          <!-- Active Selection Indicator Bar -->
          <span
            v-if="store.selectedMail?.id === mail.id"
            class="absolute left-0 top-2.5 bottom-2.5 w-[2.5px] rounded-r-full bg-[var(--text-primary)]"
          />

          <!-- Monogram Avatar + Unread Dot -->
          <div class="relative flex-shrink-0 mt-0.5">
            <div
              :class="[
                'w-8 h-8 rounded-full flex items-center justify-center text-[12px] font-medium border transition',
                !mail.is_read
                  ? 'bg-[var(--bg-active)] border-[var(--border-strong)] text-[var(--text-primary)]'
                  : 'bg-[var(--bg-subtle)] border-[var(--border-hairline)] text-[var(--text-secondary)]'
              ]"
            >
              {{ getInitial(mail.sender) }}
            </div>
            <span
              v-if="!mail.is_read"
              class="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-[var(--accent-blue)] ring-2 ring-[var(--bg-sheet)]"
            />
          </div>

          <!-- Mail Content Column -->
          <div class="flex-1 min-w-0">
            <div class="flex items-center justify-between gap-2">
              <span
                :class="[
                  'text-[12.5px] truncate',
                  !mail.is_read
                    ? 'font-semibold text-[var(--text-primary)]'
                    : 'font-medium text-[var(--text-secondary)]'
                ]"
                :title="mail.sender"
              >
                {{ formatSenderName(mail.sender) }}
              </span>
              <span class="text-[11px] font-mono tabular-nums text-[var(--text-muted)] flex-shrink-0">
                {{ formatTime(mail.created_at) }}
              </span>
            </div>

            <div class="flex items-center gap-1.5 mt-0.5">
              <p
                :class="[
                  'text-[12.5px] truncate',
                  !mail.is_read
                    ? 'font-medium text-[var(--text-primary)]'
                    : 'font-normal text-[var(--text-secondary)]'
                ]"
              >
                {{ mail.subject || '(无主题)' }}
              </p>
              <span
                v-if="extractQuickOtp(mail)"
                class="px-1.5 py-0.2 rounded bg-emerald-500/10 text-[var(--accent-emerald)] border border-emerald-500/20 text-[10px] font-mono font-medium flex-shrink-0"
              >
                {{ extractQuickOtp(mail) }}
              </span>
            </div>

            <p class="text-[11.5px] text-[var(--text-muted)] truncate mt-0.5 leading-relaxed">
              {{ mail.preview }}
            </p>

            <!-- Meta Footer (Only when unified view or starred/attachments) -->
            <div
              v-if="recipientLine(mail) || mail.has_attachments || mail.is_starred || visibleTags(mail).length"
              class="flex items-center justify-between mt-1.5"
            >
              <div class="flex items-center gap-1.5 min-w-0 overflow-hidden">
                <span
                  v-if="recipientLine(mail)"
                  class="text-[10.5px] font-mono text-[var(--text-muted)] truncate min-w-0"
                  :title="`收件人 ${recipientLine(mail)}`"
                >
                  → {{ recipientLine(mail) }}
                </span>
                <span
                  v-for="tag in visibleTags(mail)"
                  :key="tag"
                  class="px-1.5 py-0.2 rounded bg-[var(--bg-pill)] text-[var(--text-secondary)] text-[10px] truncate max-w-[120px] flex-shrink-0"
                >
                  {{ tag }}
                </span>
              </div>

              <div class="flex items-center gap-1.5 text-[var(--text-muted)] flex-shrink-0">
                <Paperclip v-if="mail.has_attachments" class="w-3 h-3" />
                <button
                  @click.stop="toggleStar(mail)"
                  :class="[
                    'transition',
                    mail.is_starred
                      ? 'text-[var(--accent-amber)]'
                      : 'opacity-0 group-hover:opacity-100 pm-touch-show hover:text-[var(--accent-amber)]'
                  ]"
                >
                  <Star class="w-3.5 h-3.5" :fill="mail.is_starred ? 'currentColor' : 'none'" />
                </button>
              </div>
            </div>
          </div>
        </article>
      </div>
    </div>
  </section>
</template>
